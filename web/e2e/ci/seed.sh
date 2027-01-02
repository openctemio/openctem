#!/usr/bin/env bash
# Seeds the e2e stack (web/e2e/ci/compose.yml) with what the Playwright specs
# need, then prints E2E_* variables (KEY=value lines) on stdout.
#
#   - an organization and its owner (bootstrap-admin), who signs in
#   - assets of two types, two sensors, a CTIS report with 15 findings
#     (enough for the findings picker to scroll; two name CVE-2099-0101) and 10 for the triage
#     spec, a scan with a run in progress, a scan that never ran, a remediation task
#   - one asset group, component, pentest campaign, team and assignment rule, and
#     more rows than one page holds on every list (the last blocks)
#   - an account that owns two organizations, A with 50 findings and B with 3
#     (the organization switch spec)
#
# Requires: docker (also runs psql from PSQL_IMAGE, default postgres:17-alpine), curl, jq. Env: API_IMAGE (runs /app/bootstrap-admin),
# E2E_OWNER_PASSWORD and E2E_DATABASE_URL (web/e2e/ci/make-env.sh),
# API (default http://127.0.0.1:8080), COMPOSE_NETWORK (default
# octe2e-ci_default).
set -euo pipefail

API=${API:-http://127.0.0.1:8080}
NETWORK=${COMPOSE_NETWORK:-octe2e-ci_default}
RUN=$(date +%s)
EMAIL="e2e-owner-$RUN@openctem-test.local"
OWNER_PASSWORD="${E2E_OWNER_PASSWORD:?set E2E_OWNER_PASSWORD (see web/e2e/ci/make-env.sh)}"
DATABASE_URL="${E2E_DATABASE_URL:?set E2E_DATABASE_URL}"
SLUG="e2e-$RUN"
WORK=$(mktemp -d)
JAR="$WORK/cookies"
trap 'rm -rf "$WORK"' EXIT

log() { echo "seed: $*" >&2; }

# call METHOD PATH [JSON] -> BODY; fails the script on a non-2xx answer.
call() {
  local method="$1" path="$2" data="${3:-}" csrf code
  csrf=$(awk '$6=="csrf_token"{v=$7} END{print v}' "$JAR" 2>/dev/null || true)
  local args=(-sS -o "$WORK/body" -w '%{http_code}' -X "$method" "$API$path" -b "$JAR" -c "$JAR"
    -H 'Content-Type: application/json')
  [[ -n "${ACCESS_TOKEN:-}" ]] && args+=(-H "Authorization: Bearer $ACCESS_TOKEN")
  [[ -n "$csrf" ]] && args+=(-H "X-CSRF-Token: $csrf")
  # A distinct client address (the stack trusts its own networks as
  # proxies), so a step does not share the per-address limits of the others.
  [[ -n "${XFF:-}" ]] && args+=(-H "X-Forwarded-For: $XFF")
  [[ -n "$data" ]] && args+=(-d "$data")
  code=$(curl "${args[@]}")
  # Sign-in routes allow a few calls a minute per address: wait and retry.
  local tries=0
  while [[ "$code" == 429 && $tries -lt 8 ]]; do
    tries=$((tries + 1))
    sleep 10
    code=$(curl "${args[@]}")
  done
  BODY=$(cat "$WORK/body")
  if [[ ! "$code" =~ ^2 ]]; then
    log "$method $path -> $code: $(head -c 300 <<<"$BODY")"
    exit 1
  fi
}

log "organization and owner"
# Capture the output even when bootstrap-admin fails, so its error is printed.
# The output is captured, so -print-secrets; the URL goes in the environment.
setup=$(DATABASE_URL="$DATABASE_URL" docker run --rm --network "$NETWORK" -e DATABASE_URL \
  --entrypoint /app/bootstrap-admin "${API_IMAGE:?set API_IMAGE}" \
  -print-secrets \
  -email="e2e-admin-$RUN@openctem-test.local" -no-backup \
  -org-name="E2E Org $RUN" -org-slug="$SLUG" -org-owner-email="$EMAIL" 2>&1) || {
  log "bootstrap-admin failed:"
  echo "$setup" >&2
  exit 1
}
# The link carries the token in the URL fragment (set-password#token=...), so it
# never reaches a server log or a Referer header.
TOKEN=$({ grep -o 'set-password#token=[^&[:space:]]*' <<<"$setup" || true; } | head -1 | sed 's/.*token=//')
if [[ -z "$TOKEN" ]]; then
  log "bootstrap-admin printed no set-password link:"
  echo "$setup" >&2
  exit 1
fi
# A new organization requires two-factor authentication for its owners and
# admins (security.mfa_required_for_admins), so a password login answers with
# an enrollment challenge and no tenants. The specs sign in with a password,
# so the seed turns that requirement off for its organization, as for
# organizations that existed before the policy. Done in the database: nobody
# can sign in to change it before enrolling.
docker run --rm -i --network "$NETWORK" -e PGCONNECT_TIMEOUT=10 "${PSQL_IMAGE:-postgres:17-alpine}" \
  psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -qtA -v slug="$SLUG" >/dev/null <<'SQL'
UPDATE tenants
   SET settings = settings || jsonb_build_object('security',
         COALESCE(settings->'security', '{}'::jsonb) || '{"mfa_required_for_admins": false}'::jsonb)
 WHERE slug = :'slug';
SQL
call POST /api/v1/auth/reset-password "{\"token\":\"$TOKEN\",\"new_password\":\"$OWNER_PASSWORD\"}"
call POST /api/v1/auth/login "{\"email\":\"$EMAIL\",\"password\":\"$OWNER_PASSWORD\"}"
TENANT_ID=$(jq -r --arg s "$SLUG" '(.tenants // [])[] | select(.slug==$s) | .id' <<<"$BODY")
if [[ -z "$TENANT_ID" ]]; then
  # Never print the body: a challenge carries a token.
  log "login returned no tenant $SLUG (response keys: $(jq -c 'keys' <<<"$BODY"))"
  exit 1
fi
call POST /api/v1/auth/token "{\"tenant_id\":\"$TENANT_ID\"}"
ACCESS_TOKEN=$(jq -r .access_token <<<"$BODY")

log "vulnerability feeds off"
# The API image imports the public vulnerability bundle (VULNFEED_BASE_URL
# defaults to the official release) and EPSS at start-up, so what the stack
# holds depends on the publisher's clock and on the network: once the newest
# data is older than the freshness limit (12 hours), every page shows the
# "Vulnerability data is out of date" banner and the first-load stability
# specs fail at a certain hour of the day. A CI stack needs no feed data (the
# CVE catalog rows are seeded below): switch the sources off, which the
# freshness watch does not expect anything from, and drop what an import
# already wrote and the watch's stored answer, so the banner is off from the
# first page. A spec of the banner itself mocks /api/v1/threat-intel/freshness.
docker run --rm -i --network "$NETWORK" -e PGCONNECT_TIMEOUT=10 "${PSQL_IMAGE:-postgres:17-alpine}" \
  psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -qtA >/dev/null <<'SQL'
UPDATE threat_intel_sync_status SET is_enabled = false;
DELETE FROM cve_records;
DELETE FROM platform_settings WHERE key = 'feed_freshness.state';
SQL

log "assets"
call POST /api/v1/assets '{"name":"e2e-web.example.com","type":"domain","criticality":"high","description":"e2e asset","tags":["e2e"]}'
call POST /api/v1/assets '{"name":"10.20.30.40","type":"ip_address","criticality":"medium"}'
# Active scans touch only assets the organization owns (RFC-036 active probe
# gate): a scope target covering the e2e domain lets the seed scan run.
call POST /api/v1/scope/targets '{"target_type":"domain","pattern":"e2e-web.example.com","description":"e2e scope"}'

log "http services with service facts"
# 41-assets-service-facts: one service with more facts than a list cell holds
# (status, port, two addresses, a CNAME, an edge provider, TLS and four
# technologies), one with few. Technologies have no write endpoint (scanners
# report them), so the seed inserts them.
call POST /api/v1/assets '{"name":"https://e2e-edge.example.com","type":"http_service","criticality":"medium","properties":{"status_code":301,"port":443,"protocol":"https","scheme":"https","has_tls":true,"ip_addresses":["162.159.140.229","172.66.0.227"],"cname_target":"e2e-edge.example.com.cdn.cloudflare.net","cdn":"Cloudflare"}}'
EDGE_ID=$(jq -r .id <<<"$BODY")
call POST /api/v1/assets '{"name":"https://e2e-app.example.com","type":"http_service","criticality":"low","properties":{"status_code":200,"port":443,"protocol":"https","scheme":"https","has_tls":true}}'
docker run --rm -i --network "$NETWORK" -e PGCONNECT_TIMEOUT=10 "${PSQL_IMAGE:-postgres:17-alpine}" \
  psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -qtA -v asset="$EDGE_ID" >/dev/null <<'SQL'
INSERT INTO asset_technologies (tenant_id, asset_id, name_key, name, version, category, first_seen, last_seen)
SELECT a.tenant_id, a.id, t.k, t.n, t.v, t.c, now(), now()
  FROM assets a,
       (VALUES ('nginx', 'nginx', '1.25.3', 'web_server'), ('react', 'React', '18.3.1', 'js_library'),
               ('cloudflare', 'Cloudflare', '', 'cdn'), ('hsts', 'HSTS', '', 'security_header')) AS t(k, n, v, c)
 WHERE a.id = :'asset';
SQL

# 62-list-toolbar-stability (CVE catalog tab): the shared CVE catalog is filled
# by intelligence feeds, which a CI stack does not sync, so the seed inserts a
# few catalog entries (reserved 2099 block, none of the CVEs the findings above
# name). Global rows: no tenant.
docker run --rm -i --network "$NETWORK" -e PGCONNECT_TIMEOUT=10 "${PSQL_IMAGE:-postgres:17-alpine}" \
  psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -qtA >/dev/null <<'SQL'
INSERT INTO vulnerabilities (cve_id, external_id, namespace, origin, title, severity, cvss_score, epss_score,
                             exploit_available, exploit_maturity, cisa_kev_date_added, cisa_kev_due_date, published_at)
VALUES ('CVE-2099-0201', 'CVE-2099-0201', 'CVE', 'nvd', 'Remote code execution in the e2e request parser', 'critical', 9.8, 0.97, true, 'weaponized', '2099-01-02', '2099-01-23', '2099-01-01'),
       ('CVE-2099-0202', 'CVE-2099-0202', 'CVE', 'nvd', 'Path traversal in the e2e archive extractor', 'high', 8.1, 0.12, true, 'poc', NULL, NULL, '2099-01-05'),
       ('CVE-2099-0203', 'CVE-2099-0203', 'CVE', 'nvd', 'SQL injection in the e2e report filter', 'high', 7.5, 0.004, false, 'none', NULL, NULL, '2099-02-01'),
       ('CVE-2099-0204', 'CVE-2099-0204', 'CVE', 'nvd', 'Cross-site scripting in the e2e search page', 'medium', 6.1, 0.0004, false, 'none', NULL, NULL, '2099-02-10'),
       ('CVE-2099-0205', 'CVE-2099-0205', 'CVE', 'nvd', 'Information disclosure in the e2e status endpoint', 'low', 3.1, NULL, false, 'none', NULL, NULL, '2099-03-01')
ON CONFLICT DO NOTHING;
SQL

log "risk trend"
# Program health draws open findings over time from the daily risk snapshots
# (a controller writes them once a day): 90 days of them, the page's default
# window, so the trend chart and its screen-reader table render with a full
# series (31-page-rhythm, helpers/scroll-end.ts).
docker run --rm -i --network "$NETWORK" -e PGCONNECT_TIMEOUT=10 "${PSQL_IMAGE:-postgres:17-alpine}" \
  psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -qtA -v tid="$TENANT_ID" >/dev/null <<'SQL'
INSERT INTO risk_snapshots (tenant_id, snapshot_date, risk_score_avg, risk_score_max, findings_open, p0_open, p1_open)
SELECT :'tid'::uuid, CURRENT_DATE - d, 40 + d % 7, 80, 120 - d, d % 3, 2 + d % 4
  FROM generate_series(1, 90) AS d;
SQL

log "sensors and a CTIS report"
# The seed pushes its report from a worker sensor without a command. A new
# tenant holds such reports for review (RFC-040 §5.3, mode "quarantine");
# switch to "warn" so the report is applied, as for tenants that existed
# before that policy.
call PUT /api/v1/sensors/result-policy '{"mode":"warn"}'
# A new tenant requires key-bound identity (RFC-052 D-4): sensors pair, no
# API key can be created. The seed needs bearer keys (it pushes with curl),
# so it allows them, as for tenants that existed before that policy.
call PUT /api/v1/sensors/identity-policy '{"bearer_keys_allowed":true}'
call POST /api/v1/sensors '{"name":"e2e-sensor","type":"worker","execution_mode":"daemon","tools":["nuclei"],"capabilities":["vulnerability"]}'
KEY=$(jq -r .api_key <<<"$BODY")
SENSOR_ID=$(jq -r .sensor.id <<<"$BODY")
# A new sensor starts at trust level New (RFC-052 §5: passive work only, no
# results without a job). The seed pushes its report without a job, so it
# promotes the sensor and allows push ingest, as an administrator would, and
# raises its tier ceiling so workflow scans of active steps can be saved
# (19-scan-lifecycle).
call GET "/api/v1/sensors/$SENSOR_ID/grant"
GRANT=$(jq -c '.trust_level = "trusted" | .allow_push_ingest = true | .tier_ceiling = 2
  | del(.sensor_id, .legacy_broad, .updated_at, .effective, .profile)' <<<"$BODY")
call PUT "/api/v1/sensors/$SENSOR_ID/grant" "$GRANT"
call POST /api/v1/sensors '{"name":"e2e-sensor-b","type":"worker","execution_mode":"daemon","tools":["nuclei"],"capabilities":["vulnerability"]}'

# A heartbeat brings e2e-sensor online and reports nuclei as installed. Ingest
# accepts a report only from a tool the sensor has reported (sensors.tools was
# dropped, #1254), and dispatch counts only reported tools too (#824). Nothing
# claims the scan's job below, so its run stays in progress for
# 10-scan-detail-runs. It reports a release and an SDK pseudo-version (a
# build of an unreleased commit, 40 characters): the drawer specs check that
# a value that long stays inside its column (30-drawer-text-layout). Both are
# at or above the platform's minimums: an unsupported version would be the
# sensor's reason in the list, in front of the missing policy (49-sensors-list).
#
# Its local policy is reported in two steps. A sensor that requires a local
# policy and has none refuses every job with a target (it fails closed), so
# the scan below could not be triggered while it is reported that way. The
# first heartbeat reports no policy at all (the platform's scope decides);
# the second, after the trigger, reports the policy absent while required, so
# the sensor's drawer offers the suggested policy (41-sensor-policy-suggestion).
heartbeat() {
  local policy=$1 code
  code=$(curl -sS -o "$WORK/body" -w '%{http_code}' -X POST "$API/api/v2/sensor/heartbeat" \
    -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
    -d '{"status":"online","version":"v0.46.0","scanners":["nuclei"],"tools":[{"name":"nuclei","kind":"scanner","installed":true}],"sdk":{"name":"openctem-sdk-go","version":"v0.46.1-0.20261025003926-6373f2417870"},"sensor":{"name":"openctem-sensor","version":"v0.46.0"}'"$policy"'}')
  [[ "$code" =~ ^2 ]] || { log "heartbeat -> $code: $(head -c 300 "$WORK/body")"; exit 1; }
}
heartbeat ''

findings=$({
  # Each says how to fix it, so the finding page has its Fix row (08).
  for i in $(seq 1 15); do
    # The first two (one per asset) name one CVE: the vulnerability page spec
    # (40) opens it. Two findings of one CVE on one asset would be merged.
    cve=''
    [[ $i -le 2 ]] && cve=',"vulnerability":{"ids":[{"type":"cve","id":"CVE-2099-0101"}]}'
    printf '{"type":"vulnerability","title":"E2E finding %02d","severity":"%s","rule_id":"e2e-%02d","asset_ref":"a%d","description":"e2e","remediation":{"recommendation":"Update the e2e service to the current release."}%s}\n' \
      "$i" "$([[ $((i % 3)) == 0 ]] && echo critical || echo medium)" "$i" "$((i % 2 + 1))" "$cve"
  done
  # Ten more for the triage mode spec (36-findings-triage-mode), which decides
  # them: no other spec reads them.
  for i in $(seq 1 10); do
    printf '{"type":"vulnerability","title":"E2E triage %02d","severity":"high","rule_id":"e2e-tri-%02d","asset_ref":"a1","description":"e2e triage"}\n' \
      "$i" "$i"
  done
  # Four for the seeded remediation tasks (the tasks and campaigns lists, 14
  # and 75): a finding belongs to one task, so the specs that create a task
  # from the "E2E finding" rows (21) never meet these.
  for i in $(seq 1 4); do
    printf '{"type":"vulnerability","title":"E2E remediation %02d","severity":"high","rule_id":"e2e-rem-%02d","asset_ref":"a1","description":"e2e remediation"}\n' \
      "$i" "$i"
  done
  # One web finding with the proof nuclei sends (an HTTP exchange, then its
  # curl item) for the drawer evidence spec (31-finding-drawer-evidence). The
  # Authorization value must arrive masked. The AI contributions below are on it
  # too (79-finding-ai-contributions); no other spec reads it.
  jq -nc '{
    type: "vulnerability", title: "E2E evidence 01", severity: "low",
    rule_id: "e2e-evidence-01", asset_ref: "a1", description: "e2e evidence",
    evidence_items: [
      { kind: "http_exchange",
        http: {
          request: { method: "GET", url: "https://e2e-web.example.com/wp-admin/js/theme.js",
            http_version: "HTTP/1.1",
            headers: [ { name: "Host", value: "e2e-web.example.com" },
                       { name: "Authorization", value: "Bearer e2e-not-a-real-token-0001" } ] },
          response: { status: 200, reason: "OK", http_version: "HTTP/1.1",
            headers: [ { name: "Content-Type", value: "text/html" },
                       { name: "Server", value: "e2e" } ],
            body: "<html><script>window.__pwned=1</script> e2e theme preview wp-version 7.1.0</html>" } },
        match: [ { location: "response", part: "body", start: 69, end: 74, matcher: "version" } ],
        extracted: [ "{\"link\":\"https:\\/\\/e2e-web.example.com\\/wp-json\\/tribe\\/events\\/v1\\/organizers\\/?id=24148&status=publish\",\"global_id_lineage\":[\"e2e-web.example.com?id=24148\"]}" ] },
      { kind: "curl",
        text: "curl -X GET -H \"Authorization: Bearer e2e-not-a-real-token-0001\" https://e2e-web.example.com/wp-admin/js/theme.js" }
    ]
  }'
} | jq -s .)
# The report goes to the v2 results resource (one PUT is a whole report).
# CTIS 2.0: metadata.id is the producer's UUIDv7 (here the same value as the
# report id of the URL, which binds the delivery).
ms=$(printf '%012x' "$(date +%s%3N)"); rnd=$(openssl rand -hex 10)
REPORT_ID="${ms:0:8}-${ms:8:4}-7${rnd:0:3}-$(printf '%x' $(( (0x${rnd:3:1} & 3) | 8 )))${rnd:4:3}-${rnd:8:12}"
jq -n --arg id "$REPORT_ID" --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --argjson findings "$findings" '{
  version: "2.0",
  metadata: { id: $id, generated_at: $ts, channel: "scanner" },
  tool: { name: "nuclei", version: "3.3.0" },
  assets: [
    { id: "a1", type: "domain_name", value: "e2e-web.example.com" },
    { id: "a2", type: "domain_name", value: "e2e-api.example.com" }
  ],
  findings: $findings
}' >"$WORK/report.json"
DIGEST=$(openssl dgst -sha256 -binary "$WORK/report.json" | base64)
code=$(curl -sS -o "$WORK/body" -w '%{http_code}' -X PUT "$API/api/v2/sensor/results/$REPORT_ID" \
  -H "Authorization: Bearer $KEY" -H 'Content-Type: application/vnd.ctis+json; version=2.0' \
  -H "Content-Digest: sha-256=:$DIGEST:" --data-binary @"$WORK/report.json")
[[ "$code" =~ ^2 ]] || { log "ingest -> $code: $(head -c 300 "$WORK/body")"; exit 1; }

log "credential leaks"
# /credentials (specs 36 and 62): a list with rows, so its toolbar, chips and
# grouping are drawn. Every severity, four sources, one long identifier, one
# leak dated today ("Recent"), one without a breach date. No secret values.
TODAY=$(date -u +%F)
call POST /api/v1/credentials/import "{\"credentials\":[
  {\"identifier\":\"e2e-alice@example.com\",\"credential_type\":\"password\",\"severity\":\"critical\",\"source\":{\"type\":\"data_breach\",\"name\":\"e2e breach\"},\"dedup_key\":{\"breach_name\":\"e2e breach\",\"breach_date\":\"$TODAY\"},\"context\":{\"email\":\"e2e-alice@example.com\",\"username\":\"alice\"}},
  {\"identifier\":\"e2e-alice@example.com\",\"credential_type\":\"access_token\",\"severity\":\"high\",\"source\":{\"type\":\"dark_web\"},\"dedup_key\":{\"breach_name\":\"e2e market\",\"breach_date\":\"2024-03-01\"},\"context\":{\"email\":\"e2e-alice@example.com\"}},
  {\"identifier\":\"e2e-ci-deploy-key\",\"credential_type\":\"api_key\",\"severity\":\"medium\",\"source\":{\"type\":\"code_repository\"},\"dedup_key\":{\"repository\":\"example.com/e2e/app\",\"file_path\":\"deploy/ci.env\"}},
  {\"identifier\":\"e2e-a-very-long-service-account-name-for-the-reporting-pipeline@example.com\",\"credential_type\":\"refresh_token\",\"severity\":\"low\",\"source\":{\"type\":\"paste_site\"},\"dedup_key\":{\"paste_id\":\"e2e-paste-1\"}},
  {\"identifier\":\"e2e-bob\",\"credential_type\":\"password\",\"severity\":\"info\",\"source\":{\"type\":\"data_breach\",\"name\":\"e2e old breach\"},\"dedup_key\":{\"breach_name\":\"e2e old breach\",\"breach_date\":\"2019-07-15\"},\"context\":{\"username\":\"e2e-bob\"}}
]}"

log "a scan that never ran (the request budget loads its page: a run in progress polls every 10 s)"
call POST /api/v1/scans/ '{"name":"E2E scan never run","scan_type":"single","scanner_name":"nuclei","targets":["e2e-web.example.com"],"schedule_type":"manual"}'

log "a scan with a run in progress"
call POST /api/v1/scans/ '{"name":"E2E scan","scan_type":"single","scanner_name":"nuclei","targets":["e2e-web.example.com"],"schedule_type":"manual"}'
call POST "/api/v1/scans/$(jq -r .id <<<"$BODY")/trigger" '{}'
heartbeat ',"local_policy":{"state":"absent","required":true}'

log "remediation campaign"
call POST /api/v1/remediation/campaigns '{"name":"E2E remediation campaign","description":"e2e","priority":"high"}'

# Ingest is asynchronous: wait until the findings are listed.
for _ in $(seq 1 30); do
  call GET "/api/v1/findings?per_page=50"
  n=$(jq -r '[.data[]? | select(.title|startswith("E2E finding"))] | length' <<<"$BODY")
  nt=$(jq -r '[.data[]? | select(.title|startswith("E2E triage"))] | length' <<<"$BODY")
  nr=$(jq -r '[.data[]? | select(.title|startswith("E2E remediation"))] | length' <<<"$BODY")
  [[ "$n" -ge 15 && "$nt" -ge 10 && "$nr" -ge 4 ]] && break
  sleep 1
done
[[ "$n" -ge 15 && "$nt" -ge 10 && "$nr" -ge 4 ]] || { log "only $n of 15 findings, $nt of 10 triage and $nr of 4 remediation findings visible"; exit 1; }

log "remediation tasks (the tasks and campaigns lists)"
# Two tasks of the four remediation findings, one in the campaign with a due date, so the
# lists show progress, owners, deadlines and a campaign with tasks.
FIDS=$(jq -c '[.data[]? | select(.title|startswith("E2E remediation")) | .id]' <<<"$BODY")
call GET "/api/v1/remediation/campaigns?per_page=5"
CAMPAIGN_ID=$(jq -r '[.data[]? | select(.name=="E2E remediation campaign")][0].id // empty' <<<"$BODY")
DUE=$(date -u -d '+5 days' +%Y-%m-%dT00:00:00Z 2>/dev/null || date -u -v+5d +%Y-%m-%dT00:00:00Z)
call POST /api/v1/remediation/tasks "{\"title\":\"E2E upgrade OpenSSH on the edge hosts\",\"finding_ids\":$(jq -c '.[0:3]' <<<"$FIDS"),\"deadline\":\"$DUE\"${CAMPAIGN_ID:+,\"campaign_id\":\"$CAMPAIGN_ID\"}}"
call POST /api/v1/remediation/tasks "{\"title\":\"E2E renew the certificate on shop.example.com\",\"finding_ids\":$(jq -c '.[3:4]' <<<"$FIDS")}"

log "a member (E2E_LIMITED_*)"
# The member-or-viewer checks in 09, 11 and 12 skip without one.
MEMBER_EMAIL="e2e-member-$RUN@openctem-test.local"
MEMBER_PASSWORD="$(openssl rand -hex 10)Q$(openssl rand -hex 3)"
call GET /api/v1/roles
ROLE_ID=$(jq -r '[(.roles // .data // .)[] | select((.slug // .name | ascii_downcase) == "member")][0].id' <<<"$BODY")
[[ -n "$ROLE_ID" && "$ROLE_ID" != null ]] || { log "no member role"; exit 1; }
call POST "/api/v1/tenants/$SLUG/invitations" "{\"email\":\"$MEMBER_EMAIL\",\"role_ids\":[\"$ROLE_ID\"]}"
INVITE_TOKEN=$(jq -r .token <<<"$BODY")

# The specs sign in through the form; end this API session.
call POST /api/v1/auth/logout '{}'

ACCESS_TOKEN=
JAR="$WORK/member-cookies"
# Registering with the invitation token is the way in when public sign-up is
# off (SIGNUP_MODE=disabled, the default); it also proves the address.
call POST /api/v1/auth/register "{\"email\":\"$MEMBER_EMAIL\",\"password\":\"$MEMBER_PASSWORD\",\"name\":\"E2E Member\",\"invitation_token\":\"$INVITE_TOKEN\"}"
call POST /api/v1/auth/login "{\"email\":\"$MEMBER_EMAIL\",\"password\":\"$MEMBER_PASSWORD\"}"
call POST /api/v1/invitations/accept-with-refresh "{\"token\":\"$INVITE_TOKEN\",\"refresh_token\":\"$(jq -r '.refresh_token // empty' <<<"$BODY")\"}"
call POST /api/v1/auth/logout '{}'

log "an account in two organizations (E2E_SWITCH_*)"
# 56-organization-switch signs in as an account that belongs to two
# organizations of its own and switches between them. The main owner keeps
# one organization (with two, every spec's sign-in would stop at the
# organization picker). Organization A gets enough findings for a fifth page
# of ten, B a few: the spec tells them apart by id.
SWITCH_EMAIL="e2e-switch-$RUN@openctem-test.local"
SWITCH_PASSWORD="$(openssl rand -hex 10)S$(openssl rand -hex 3)"
SWITCH_TOKEN=
for which in A B; do
  slug="$SLUG-switch-$(tr 'AB' 'ab' <<<"$which")"
  # The same administrator as above (left unchanged); the second run names
  # the account the first one created, which then owns both.
  out=$(DATABASE_URL="$DATABASE_URL" docker run --rm --network "$NETWORK" -e DATABASE_URL \
    --entrypoint /app/bootstrap-admin "${API_IMAGE:?set API_IMAGE}" \
    -print-secrets \
    -email="e2e-admin-$RUN@openctem-test.local" -no-backup \
    -org-name="E2E Switch $which $RUN" -org-slug="$slug" -org-owner-email="$SWITCH_EMAIL" 2>&1) || {
    log "bootstrap-admin (switch $which) failed:"
    echo "$out" >&2
    exit 1
  }
  if [[ "$which" == A ]]; then
    SWITCH_TOKEN=$({ grep -o 'set-password#token=[^&[:space:]]*' <<<"$out" || true; } | head -1 | sed 's/.*token=//')
    [[ -n "$SWITCH_TOKEN" ]] || { log "no set-password link for $SWITCH_EMAIL:"; echo "$out" >&2; exit 1; }
  fi
done
docker run --rm -i --network "$NETWORK" -e PGCONNECT_TIMEOUT=10 "${PSQL_IMAGE:-postgres:17-alpine}" \
  psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -qtA -v a="$SLUG-switch-a" -v b="$SLUG-switch-b" >/dev/null <<'SQL'
UPDATE tenants
   SET settings = settings || jsonb_build_object('security',
         COALESCE(settings->'security', '{}'::jsonb) || '{"mfa_required_for_admins": false}'::jsonb)
 WHERE slug IN (:'a', :'b');
SQL
ACCESS_TOKEN=
JAR="$WORK/switch-cookies"
call POST /api/v1/auth/reset-password "{\"token\":\"$SWITCH_TOKEN\",\"new_password\":\"$SWITCH_PASSWORD\"}"
call POST /api/v1/auth/login "{\"email\":\"$SWITCH_EMAIL\",\"password\":\"$SWITCH_PASSWORD\"}"
LOGIN_BODY="$BODY"
for which in A B; do
  slug="$SLUG-switch-$(tr 'AB' 'ab' <<<"$which")"
  tid=$(jq -r --arg s "$slug" '(.tenants // [])[] | select(.slug==$s) | .id' <<<"$LOGIN_BODY")
  [[ -n "$tid" ]] || { log "login of $SWITCH_EMAIL lists no $slug"; exit 1; }
  ACCESS_TOKEN=
  call POST /api/v1/auth/token "{\"tenant_id\":\"$tid\"}"
  ACCESS_TOKEN=$(jq -r .access_token <<<"$BODY")
  call POST /api/v1/assets "{\"name\":\"switch-$(tr 'AB' 'ab' <<<"$which").example.com\",\"type\":\"domain\",\"criticality\":\"medium\"}"
  asset=$(jq -r '.id // .data.id' <<<"$BODY")
  count=$([[ "$which" == A ]] && echo 50 || echo 3)
  for i in $(seq 1 "$count"); do
    call POST /api/v1/findings "$(printf '{"asset_id":"%s","source":"manual","tool_name":"e2e","rule_id":"switch-%s-%02d","message":"Switch %s finding %02d","severity":"high"}' \
      "$asset" "$which" "$i" "$which" "$i")"
  done
done

# 57-invitation-accept: two pending invitations into organization B, one for
# an account with an organization of its own (E2E_INVITEE_*), one for an
# account with none yet (E2E_INVITEE_NEW_*). Not into the main organization:
# its members page would then read the roles of pending invitations, past
# that page's request budget (16-request-budget).
call GET /api/v1/roles
INVITE_ROLE_ID=$(jq -r '[(.roles // .data // .)[] | select((.slug // .name | ascii_downcase) == "member")][0].id' <<<"$BODY")
[[ -n "$INVITE_ROLE_ID" && "$INVITE_ROLE_ID" != null ]] || { log "no member role in $SLUG-switch-b"; exit 1; }
INVITEE_EMAIL="e2e-invitee-$RUN@openctem-test.local"
INVITEE_PASSWORD="$(openssl rand -hex 10)I$(openssl rand -hex 3)"
call POST "/api/v1/tenants/$SLUG-switch-b/invitations" "{\"email\":\"$INVITEE_EMAIL\",\"role_ids\":[\"$INVITE_ROLE_ID\"]}"
INVITEE_TOKEN=$(jq -r .token <<<"$BODY")
INVITEE_NEW_EMAIL="e2e-invitee-new-$RUN@openctem-test.local"
INVITEE_NEW_PASSWORD="$(openssl rand -hex 10)N$(openssl rand -hex 3)"
call POST "/api/v1/tenants/$SLUG-switch-b/invitations" "{\"email\":\"$INVITEE_NEW_EMAIL\",\"role_ids\":[\"$INVITE_ROLE_ID\"]}"
INVITEE_NEW_TOKEN=$(jq -r .token <<<"$BODY")
if [[ -n "${E2E_FAKE_GOOGLE:-}" ]]; then
  # 66-first-sign-in: a pending invitation into organization B for an address
  # that signs in with Google for the first time (closed sign-up admits it).
  SOCIAL_INVITED_EMAIL="e2e-social-invited-$RUN@openctem-test.local"
  call POST "/api/v1/tenants/$SLUG-switch-b/invitations" "{\"email\":\"$SOCIAL_INVITED_EMAIL\",\"role_ids\":[\"$INVITE_ROLE_ID\"]}"
fi
call POST /api/v1/auth/logout '{}'

log "invitees (E2E_INVITEE_*)"
# The first invitee owns an organization of its own (its home); the second
# registers with its invitation token and has no organization. Neither
# accepts here: 57-invitation-accept does, in the browser.
out=$(DATABASE_URL="$DATABASE_URL" docker run --rm --network "$NETWORK" -e DATABASE_URL \
  --entrypoint /app/bootstrap-admin "${API_IMAGE:?set API_IMAGE}" \
  -print-secrets \
  -email="e2e-admin-$RUN@openctem-test.local" -no-backup \
  -org-name="E2E Invitee Home $RUN" -org-slug="$SLUG-invitee-home" -org-owner-email="$INVITEE_EMAIL" 2>&1) || {
  log "bootstrap-admin (invitee) failed:"
  echo "$out" >&2
  exit 1
}
INVITEE_SET_TOKEN=$({ grep -o 'set-password#token=[^&[:space:]]*' <<<"$out" || true; } | head -1 | sed 's/.*token=//')
[[ -n "$INVITEE_SET_TOKEN" ]] || { log "no set-password link for $INVITEE_EMAIL:"; echo "$out" >&2; exit 1; }
docker run --rm -i --network "$NETWORK" -e PGCONNECT_TIMEOUT=10 "${PSQL_IMAGE:-postgres:17-alpine}" \
  psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -qtA -v slug="$SLUG-invitee-home" >/dev/null <<'SQL'
UPDATE tenants
   SET settings = settings || jsonb_build_object('security',
         COALESCE(settings->'security', '{}'::jsonb) || '{"mfa_required_for_admins": false}'::jsonb)
 WHERE slug = :'slug';
SQL
ACCESS_TOKEN=
JAR="$WORK/invitee-cookies"
call POST /api/v1/auth/reset-password "{\"token\":\"$INVITEE_SET_TOKEN\",\"new_password\":\"$INVITEE_PASSWORD\"}"
JAR="$WORK/invitee-new-cookies"
call POST /api/v1/auth/register "{\"email\":\"$INVITEE_NEW_EMAIL\",\"password\":\"$INVITEE_NEW_PASSWORD\",\"name\":\"E2E Invitee\",\"invitation_token\":\"$INVITEE_NEW_TOKEN\"}"

if [[ -n "${E2E_FAKE_GOOGLE:-}" ]]; then
  log "an organization that requires two-factor authentication (E2E_MFA_ORG*)"
  # 66-first-sign-in: invitations into it for a first Google sign-in and for a
  # new password account; the requirement is turned on after the owner has
  # sent them (an owner without 2FA could not open it afterwards).
  MFA_OWNER_EMAIL="e2e-2fa-owner-$RUN@openctem-test.local"
  MFA_OWNER_PASSWORD="$(openssl rand -hex 10)M$(openssl rand -hex 3)"
  out=$(DATABASE_URL="$DATABASE_URL" docker run --rm --network "$NETWORK" -e DATABASE_URL \
    --entrypoint /app/bootstrap-admin "${API_IMAGE:?set API_IMAGE}" \
    -print-secrets \
    -email="e2e-admin-$RUN@openctem-test.local" -no-backup \
    -org-name="E2E 2FA $RUN" -org-slug="$SLUG-2fa" -org-owner-email="$MFA_OWNER_EMAIL" 2>&1) || {
    log "bootstrap-admin (2fa) failed:"
    echo "$out" >&2
    exit 1
  }
  MFA_SET_TOKEN=$({ grep -o 'set-password#token=[^&[:space:]]*' <<<"$out" || true; } | head -1 | sed 's/.*token=//')
  [[ -n "$MFA_SET_TOKEN" ]] || { log "no set-password link for $MFA_OWNER_EMAIL"; exit 1; }
  docker run --rm -i --network "$NETWORK" -e PGCONNECT_TIMEOUT=10 "${PSQL_IMAGE:-postgres:17-alpine}" \
    psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -qtA -v slug="$SLUG-2fa" >/dev/null <<'SQL'
UPDATE tenants
   SET settings = settings || jsonb_build_object('security',
         COALESCE(settings->'security', '{}'::jsonb) || '{"mfa_required_for_admins": false}'::jsonb)
 WHERE slug = :'slug';
SQL
  ACCESS_TOKEN=
  JAR="$WORK/mfa-owner-cookies"
  call POST /api/v1/auth/reset-password "{\"token\":\"$MFA_SET_TOKEN\",\"new_password\":\"$MFA_OWNER_PASSWORD\"}"
  call POST /api/v1/auth/login "{\"email\":\"$MFA_OWNER_EMAIL\",\"password\":\"$MFA_OWNER_PASSWORD\"}"
  MFA_TENANT_ID=$(jq -r --arg s "$SLUG-2fa" '(.tenants // [])[] | select(.slug==$s) | .id' <<<"$BODY")
  call POST /api/v1/auth/token "{\"tenant_id\":\"$MFA_TENANT_ID\"}"
  ACCESS_TOKEN=$(jq -r .access_token <<<"$BODY")
  call GET /api/v1/roles
  MFA_ROLE_ID=$(jq -r '[(.roles // .data // .)[] | select((.slug // .name | ascii_downcase) == "member")][0].id' <<<"$BODY")
  SOCIAL_MFA_EMAIL="e2e-social-2fa-$RUN@openctem-test.local"
  call POST "/api/v1/tenants/$SLUG-2fa/invitations" "{\"email\":\"$SOCIAL_MFA_EMAIL\",\"role_ids\":[\"$MFA_ROLE_ID\"]}"
  PASSWORD_MFA_EMAIL="e2e-password-2fa-$RUN@openctem-test.local"
  PASSWORD_MFA_PASSWORD="$(openssl rand -hex 10)P$(openssl rand -hex 3)"
  call POST "/api/v1/tenants/$SLUG-2fa/invitations" "{\"email\":\"$PASSWORD_MFA_EMAIL\",\"role_ids\":[\"$MFA_ROLE_ID\"]}"
  PASSWORD_MFA_TOKEN=$(jq -r .token <<<"$BODY")
  call POST /api/v1/auth/logout '{}'
  ACCESS_TOKEN=
  JAR="$WORK/password-2fa-cookies"
  call POST /api/v1/auth/register "{\"email\":\"$PASSWORD_MFA_EMAIL\",\"password\":\"$PASSWORD_MFA_PASSWORD\",\"name\":\"E2E Password 2FA\",\"invitation_token\":\"$PASSWORD_MFA_TOKEN\"}"
  docker run --rm -i --network "$NETWORK" -e PGCONNECT_TIMEOUT=10 "${PSQL_IMAGE:-postgres:17-alpine}" \
    psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -qtA -v slug="$SLUG-2fa" >/dev/null <<'SQL'
UPDATE tenants
   SET settings = settings || jsonb_build_object('security',
         COALESCE(settings->'security', '{}'::jsonb) || '{"mfa_required": true}'::jsonb)
 WHERE slug = :'slug';
SQL
fi
log "sign-in journeys organization (E2E_JOURNEY_*)"
# 58-sign-in-journeys: one organization whose rules the spec switches per
# journey (open, two-factor required, identity provider required). Its owner
# signs in with a password; the spec seeds people and their sessions itself.
JOURNEY_SLUG="$SLUG-journeys"
JOURNEY_OWNER_EMAIL="e2e-journeys-owner-$RUN@openctem-test.local"
out=$(DATABASE_URL="$DATABASE_URL" docker run --rm --network "$NETWORK" -e DATABASE_URL \
  --entrypoint /app/bootstrap-admin "${API_IMAGE:?set API_IMAGE}" \
  -print-secrets \
  -email="e2e-admin-$RUN@openctem-test.local" -no-backup \
  -org-name="E2E Journeys $RUN" -org-slug="$JOURNEY_SLUG" -org-owner-email="$JOURNEY_OWNER_EMAIL" 2>&1) || {
  log "bootstrap-admin (journeys) failed:"
  echo "$out" >&2
  exit 1
}
JOURNEY_SET_TOKEN=$({ grep -o 'set-password#token=[^&[:space:]]*' <<<"$out" || true; } | head -1 | sed 's/.*token=//')
[[ -n "$JOURNEY_SET_TOKEN" ]] || { log "no set-password link for $JOURNEY_OWNER_EMAIL:"; echo "$out" >&2; exit 1; }
docker run --rm -i --network "$NETWORK" -e PGCONNECT_TIMEOUT=10 "${PSQL_IMAGE:-postgres:17-alpine}" \
  psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -qtA -v slug="$JOURNEY_SLUG" >/dev/null <<'SQL'
UPDATE tenants
   SET settings = settings || jsonb_build_object('security',
         COALESCE(settings->'security', '{}'::jsonb) || '{"mfa_required_for_admins": false}'::jsonb)
 WHERE slug = :'slug';
SQL
ACCESS_TOKEN=
JAR="$WORK/journeys-cookies"
XFF=198.18.250.1
call POST /api/v1/auth/reset-password "{\"token\":\"$JOURNEY_SET_TOKEN\",\"new_password\":\"$OWNER_PASSWORD\"}"
XFF=

log "work assigned to the owner and two watchers (My work and the finding rail)"
# /my-work lists the owner's assigned findings, and the finding rail reads
# "2 watching" with two real people: both were measured only empty before.
# The first rows of the default findings list (the ones a detail check opens)
# go to the owner; the owner and an administrator watch them (a watcher must
# be able to read the finding, and the plain member's data scope is empty).
owner_session() {
  ACCESS_TOKEN=
  JAR="$WORK/owner-again-cookies-$1"
  XFF="198.18.250.$((10 + $1))"
  call POST /api/v1/auth/login "{\"email\":\"$EMAIL\",\"password\":\"$OWNER_PASSWORD\"}"
  call POST /api/v1/auth/token "{\"tenant_id\":\"$TENANT_ID\"}"
  ACCESS_TOKEN=$(jq -r .access_token <<<"$BODY")
  XFF=
}
owner_session 1
call GET /api/v1/roles
ADMIN_ROLE_ID=$(jq -r '[(.roles // .data // .)[] | select((.slug // .name | ascii_downcase) == "admin")][0].id' <<<"$BODY")
[[ -n "$ADMIN_ROLE_ID" && "$ADMIN_ROLE_ID" != null ]] || { log "no admin role"; exit 1; }
WATCHER_EMAIL="e2e-watcher-$RUN@openctem-test.local"
WATCHER_PASSWORD="$(openssl rand -hex 10)W$(openssl rand -hex 3)"
call POST "/api/v1/tenants/$SLUG/invitations" "{\"email\":\"$WATCHER_EMAIL\",\"role_ids\":[\"$ADMIN_ROLE_ID\"]}"
WATCHER_TOKEN=$(jq -r .token <<<"$BODY")
call POST /api/v1/auth/logout '{}'
ACCESS_TOKEN=
JAR="$WORK/watcher-cookies"
XFF=198.18.250.20
call POST /api/v1/auth/register "{\"email\":\"$WATCHER_EMAIL\",\"password\":\"$WATCHER_PASSWORD\",\"name\":\"E2E Watcher\",\"invitation_token\":\"$WATCHER_TOKEN\"}"
call POST /api/v1/auth/login "{\"email\":\"$WATCHER_EMAIL\",\"password\":\"$WATCHER_PASSWORD\"}"
call POST /api/v1/invitations/accept-with-refresh "{\"token\":\"$WATCHER_TOKEN\",\"refresh_token\":\"$(jq -r '.refresh_token // empty' <<<"$BODY")\"}"
call POST /api/v1/auth/logout '{}'
XFF=
owner_session 2
call GET "/api/v1/tenants/$SLUG/members?include=user&per_page=50"
MEMBERS=$(jq -c '[(.data // .members // .)[]? | {u: (.user_id // .user.id), e: (.email // .user.email // "")}]' <<<"$BODY")
OWNER_ID=$(jq -r --arg e "$EMAIL" '[.[] | select(.e == $e)][0].u // empty' <<<"$MEMBERS")
WATCHER_ID=$(jq -r --arg e "$WATCHER_EMAIL" '[.[] | select(.e == $e)][0].u // empty' <<<"$MEMBERS")
[[ -n "$OWNER_ID" && -n "$WATCHER_ID" ]] || { log "owner or watcher missing from the member list"; exit 1; }
call GET "/api/v1/findings?per_page=6"
MINE=$(jq -c '[.data[]?.id]' <<<"$BODY")
call POST /api/v1/findings/bulk/assign "{\"finding_ids\":$MINE,\"user_id\":\"$OWNER_ID\"}"
for fid in $(jq -r '.[0:2][]' <<<"$MINE"); do
  call POST "/api/v1/findings/$fid/watchers" "{\"user_ids\":[\"$OWNER_ID\",\"$WATCHER_ID\"]}"
done
call POST /api/v1/auth/logout '{}'

log "approval requests and closes waiting for a person (queue pages)"
# /findings/approvals needs requests from another person (the administrator
# who watches above asks for false positives) and one of the owner's own;
# /findings/ready-to-close needs pending close proposals. Findings from the
# middle of the list, so the first rows (My work, the detail checks) and the
# last ones (spec 45 takes them from the end) stay free. Never an "E2E triage"
# finding: the triage spec (36) decides those, and a request already waiting on
# one makes its false positive request answer 409. The list's order mixes them
# with the others, so taking rows by position alone made spec 36 flaky.
# The organization saves "Always" for both approval levels first: a level it
# never chose lets one person decide, and the queue pages need requests that
# wait for a second person.
docker run --rm -i --network "$NETWORK" -e PGCONNECT_TIMEOUT=10 "${PSQL_IMAGE:-postgres:17-alpine}" \
  psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -qtA -v tid="$TENANT_ID" >/dev/null <<'SQL'
UPDATE tenants
   SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{finding_approvals}',
                            COALESCE(settings->'finding_approvals', '{}'::jsonb) || '{"fp_approval":"all","accept_approval":"all"}'::jsonb)
 WHERE id = :'tid'::uuid;
SQL
ACCESS_TOKEN=
JAR="$WORK/watcher-again-cookies"
XFF=198.18.250.30
call POST /api/v1/auth/login "{\"email\":\"$WATCHER_EMAIL\",\"password\":\"$WATCHER_PASSWORD\"}"
call POST /api/v1/auth/token "{\"tenant_id\":\"$TENANT_ID\"}"
ACCESS_TOKEN=$(jq -r .access_token <<<"$BODY")
XFF=
call GET "/api/v1/findings?per_page=50"
QIDS=$(jq -c '[.data[]? | select((.title // "") | startswith("E2E triage") | not) | .id]' <<<"$BODY")
[[ $(jq length <<<"$QIDS") -ge 19 ]] || { log "approval seed: only $(jq length <<<"$QIDS") findings to take"; exit 1; }
n=0
for fid in $(jq -r '.[8:13][]' <<<"$QIDS"); do
  n=$((n + 1))
  call POST "/api/v1/findings/$fid/approvals/" "{\"requested_status\":\"false_positive\",\"closure_reason\":\"detection_error\",\"justification\":\"Seeded request $n: the rule matched a test banner, not a flaw.\"}"
done
call POST /api/v1/auth/logout '{}'
owner_session 3
OWN=$(jq -r '.[13]' <<<"$QIDS")
call POST "/api/v1/findings/$OWN/approvals/" '{"requested_status":"false_positive","closure_reason":"detection_error","justification":"Seeded request from the owner."}'
call POST /api/v1/auth/logout '{}'
PROPOSED=$(jq -r '.[14:19][]' <<<"$QIDS" | paste -sd, -)
docker run --rm -i --network "$NETWORK" -e PGCONNECT_TIMEOUT=10 "${PSQL_IMAGE:-postgres:17-alpine}" \
  psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -qtA -v tid="$TENANT_ID" -v ids="$PROPOSED" >/dev/null <<'SQL'
INSERT INTO finding_closure_proposals (tenant_id, finding_id, method, evidence_at)
SELECT :'tid'::uuid, f::uuid,
       (ARRAY['covered_scan','obsolete_asset','retest_verified','claimed_fix_scan','source_reported'])[1 + (row_number() OVER ())::int % 5],
       now() + interval '1 day'
  FROM unnest(string_to_array(:'ids', ',')) AS f
ON CONFLICT DO NOTHING;
SQL

log "AI contributions on one finding (its history and the AI took part filter)"
# What the owner did through two connected applications: a change and a comment
# by one with a short name, a comment by one with a long name nobody vouches
# for. Written straight into the tables, because connecting an application
# needs a consent in the browser; begin_via_label sets the label the way the
# API does.
AI_ROWS=$(docker run --rm -i --network "$NETWORK" -e PGCONNECT_TIMEOUT=10 "${PSQL_IMAGE:-postgres:17-alpine}" \
  psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -qtA -v tid="$TENANT_ID" -v uid="$OWNER_ID" <<'SQL'
CREATE TEMP TABLE ai_seed AS
  SELECT id AS fid, uuid_generate_v7() AS c1, uuid_generate_v7() AS c2
    FROM findings WHERE tenant_id = :'tid'::uuid AND title = 'E2E evidence 01';
CREATE TEMP TABLE ai_label (id uuid);
BEGIN;
INSERT INTO ai_label
SELECT begin_via_label(:'tid'::uuid, 'connected', :'uid'::uuid, 'e2e-assistant', 'Claude', 'assistant.example.com', true, false);
INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_id, changes, source, created_at)
SELECT :'tid'::uuid, fid, 'severity_changed', 'user', :'uid'::uuid,
       '{"old_severity":"medium","new_severity":"low"}', 'api', now() - interval '3 hours'
  FROM ai_seed;
INSERT INTO finding_comments (id, tenant_id, finding_id, author_id, content, created_at, updated_at)
SELECT c1, :'tid'::uuid, fid, :'uid'::uuid, 'The theme preview answers without a session.',
       now() - interval '2 hours', now() - interval '2 hours'
  FROM ai_seed;
INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_id, changes, source, created_at)
SELECT :'tid'::uuid, fid, 'comment_added', 'user', :'uid'::uuid,
       jsonb_build_object('comment_id', c1, 'content', 'The theme preview answers without a session.'), 'api', now() - interval '2 hours'
  FROM ai_seed;
COMMIT;
BEGIN;
INSERT INTO ai_label
SELECT begin_via_label(:'tid'::uuid, 'connected', :'uid'::uuid, 'e2e-desktop', 'Desktop assistant of the platform team', '', false, false);
INSERT INTO finding_comments (id, tenant_id, finding_id, author_id, content, created_at, updated_at)
SELECT c2, :'tid'::uuid, fid, :'uid'::uuid, 'Checked again after the update.',
       now() - interval '1 hour', now() - interval '1 hour'
  FROM ai_seed;
INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_id, changes, source, created_at)
SELECT :'tid'::uuid, fid, 'comment_added', 'user', :'uid'::uuid,
       jsonb_build_object('comment_id', c2, 'content', 'Checked again after the update.'), 'api', now() - interval '1 hour'
  FROM ai_seed;
COMMIT;
SELECT count(*) FROM finding_activities a JOIN ai_label l ON l.id = a.via_id JOIN ai_seed s ON s.fid = a.finding_id;
SQL
)
[[ "$AI_ROWS" == 3 ]] || { log "AI contributions: $AI_ROWS of 3 labeled entries"; exit 1; }

log "exception rules in every state (the /exceptions list)"
# Rules of all three types in every status the page draws: pending (two, one
# with a long name), approved with and without an end, one that ends in days,
# rejected with a reason, and expired. Written straight into the table:
# approving a rule through the API needs a second person and a 2FA code.
docker run --rm -i --network "$NETWORK" -e PGCONNECT_TIMEOUT=10 "${PSQL_IMAGE:-postgres:17-alpine}" \
  psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -qtA -v tid="$TENANT_ID" -v uid="$OWNER_ID" >/dev/null <<'SQL'
INSERT INTO suppression_rules (tenant_id, name, description, suppression_type, status, rule_id, tool_name, path_pattern,
                               requested_by, requested_at, approved_by, approved_at, rejected_by, rejected_at, rejection_reason, expires_at)
SELECT :'tid'::uuid, v.name, v.descr, v.typ, v.st, v.rid, v.tool, v.path,
       :'uid'::uuid, now() - v.age, CASE WHEN v.st IN ('approved','expired') THEN :'uid'::uuid END,
       CASE WHEN v.st IN ('approved','expired') THEN now() - v.age + interval '1 hour' END,
       CASE WHEN v.st = 'rejected' THEN :'uid'::uuid END,
       CASE WHEN v.st = 'rejected' THEN now() - v.age + interval '1 hour' END,
       CASE WHEN v.st = 'rejected' THEN 'The path is production code, not a test fixture.' END,
       CASE WHEN v.endsin IS NOT NULL THEN now() + v.endsin END
  FROM (VALUES
    ('Test fixtures in the checkout service', 'Fixtures never ship', 'false_positive', 'pending', 'e2e.sql-injection', 'semgrep', 'tests/**', interval '1 day', interval '60 days'),
    ('Legacy report generator with a very long rule name that keeps going to test how the name column copes with it', 'Replaced next quarter', 'accepted_risk', 'pending', 'e2e.weak-hash', 'opengrep', 'legacy/reports/**', interval '2 days', interval '30 days'),
    ('Vendored JavaScript bundle', 'Third-party code', 'false_positive', 'approved', 'e2e.xss', 'semgrep', 'vendor/**', interval '20 days', interval '180 days'),
    ('Internal admin tool, long exception', 'Owned by platform team', 'wont_fix', 'approved', 'e2e.csrf', 'opengrep', 'tools/admin/**', interval '40 days', interval '800 days'),
    ('Staging TLS certificate', 'Rotated in the next sprint', 'accepted_risk', 'approved', 'e2e.tls-expiry', 'nuclei', NULL, interval '10 days', interval '5 days'),
    ('Generated protobuf code', 'Not editable by hand', 'false_positive', 'rejected', 'e2e.hardcoded-secret', 'betterleaks', 'gen/**', interval '15 days', interval '90 days'),
    ('Old load-test credentials', 'Environment removed', 'false_positive', 'expired', 'e2e.default-credentials', 'betterleaks', 'loadtest/**', interval '120 days', interval '-30 days')
  ) AS v(name, descr, typ, st, rid, tool, path, age, endsin);
SQL

log "one asset group, pentest campaign, team and assignment rule"
# Their pages have only an empty state without one (31-page-rhythm,
# 82-filter-sheet-once, the request budget). The rule asks for a tag no
# finding here has, so it assigns nothing.
owner_session 4
call POST /api/v1/asset-groups '{"name":"E2E asset group","environment":"production","criticality":"medium"}'
call POST /api/v1/pentest/campaigns '{"name":"E2E pentest campaign","campaign_type":"web_app","priority":"medium","scope_items":[{"type":"domain","value":"e2e-web.example.com","in_scope":true}]}'
call POST /api/v1/groups '{"name":"E2E team","slug":"e2e-team","group_type":"team"}'
call POST /api/v1/assignment-rules "{\"name\":\"E2E assignment rule\",\"priority\":1,\"conditions\":{\"asset_tags\":[\"e2e-no-such-tag\"]},\"target_group_id\":\"$(jq -r .id <<<"$BODY")\"}"
call POST /api/v1/auth/logout '{}'

log "one bounty program and one authorization letter"
# Their lists hold a row, so news can arrive on them (news-holds-still). The
# program is ended and the letter names no target: neither opens anything.
owner_session 5
printf '%%PDF-1.4\n%%%%EOF\n' >"$WORK/letter.pdf"
code=$(curl -sS -o "$WORK/body" -w '%{http_code}' -X POST "$API/api/v1/scope/letters" -b "$JAR" -c "$JAR" \
  -H "Authorization: Bearer $ACCESS_TOKEN" -H "X-CSRF-Token: $(awk '$6=="csrf_token"{v=$7} END{print v}' "$JAR")" \
  -F "file=@$WORK/letter.pdf" -F 'title=E2E authorization letter' -F 'issuer=Example' \
  -F "valid_from=$(date -u +%F)" -F "valid_until=$(date -u -d '+90 days' +%F)")
[[ "$code" =~ ^2 ]] || { log "letter -> $code: $(head -c 300 "$WORK/body")"; exit 1; }
call POST /api/v1/auth/logout '{}'
docker run --rm -i --network "$NETWORK" -e PGCONNECT_TIMEOUT=10 "${PSQL_IMAGE:-postgres:17-alpine}" \
  psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -qtA -v tid="$TENANT_ID" >/dev/null <<'SQL'
INSERT INTO bounty_programs (tenant_id, name, program_url, terms_sha256, visibility, status)
VALUES (:'tid'::uuid, 'E2E bounty program', 'https://example.com/program', repeat('a', 64), 'public', 'ended');
SQL

log "more rows than one page on every list"
# The page-2 checks (35, 35b, 62, 62b) and the sticky table header (59) need
# more than the 25 rows of one page; nothing else reads these. Last block, and
# every row sorts after the rows above (lowest severity, no risk, old dates,
# names that start with "zz" or come late), so a spec that opens the first
# rows of a list still meets the ones made for it. Written straight into the
# tables: 26 requests per list would add most of a minute.
docker run --rm -i --network "$NETWORK" -e PGCONNECT_TIMEOUT=10 "${PSQL_IMAGE:-postgres:17-alpine}" \
  psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -1 -qtA -v tid="$TENANT_ID" -v run="$RUN" >/dev/null <<'SQL'
CREATE TEMP TABLE v AS
SELECT t.id AS tid, web.id AS web, app.id AS app
  FROM tenants t
  JOIN assets web ON web.tenant_id = t.id AND web.name = 'e2e-web.example.com'
  JOIN assets app ON app.tenant_id = t.id AND app.name = 'https://e2e-app.example.com'
 WHERE t.id = :'tid'::uuid;

INSERT INTO assets (tenant_id, name, asset_type, criticality, risk_score, first_seen, last_seen, properties)
SELECT v.tid, 'zz-' || lpad(n::text, 2, '0') || '.example.com', 'certificate', 'low', 0,
       now() - interval '90 days', now() - interval '1 day',
       jsonb_build_object('subject_cn', 'zz-' || lpad(n::text, 2, '0') || '.example.com', 'issuer_cn', 'E2E Issuing CA',
                          'issuer_org', 'Example', 'signature_algorithm', 'SHA256-RSA',
                          'fingerprint', encode(sha256(('zz-' || n)::bytea), 'hex'),
                          'not_before', to_char(now() - interval '90 days', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
                          'not_after', to_char(now() + interval '200 days', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
  FROM v, generate_series(1, 26) AS n;

INSERT INTO asset_technologies (tenant_id, asset_id, name_key, name, version, category, first_seen, last_seen)
SELECT v.tid, v.app, 'zz-library-' || lpad(n::text, 2, '0'), 'ZZ Library ' || lpad(n::text, 2, '0'), '1.0.' || n, 'js_library', now(), now()
  FROM v, generate_series(1, 26) AS n;

INSERT INTO exposure_events (tenant_id, asset_id, event_type, severity, title, description, fingerprint, source, first_seen_at, last_seen_at)
SELECT v.tid, v.web, 'header_missing', 'low', 'E2E response header missing ' || lpad(n::text, 2, '0'), 'The answer sends no security header.',
       'e2e-exposure-' || n, 'e2e', now() - interval '60 days', now() - interval '1 day'
  FROM v, generate_series(1, 26) AS n;

INSERT INTO vulnerabilities (cve_id, external_id, namespace, origin, title, severity, cvss_score, published_at)
SELECT 'CVE-2099-' || (300 + n)::text, 'CVE-2099-' || (300 + n)::text, 'CVE', 'nvd',
       'Verbose error page in e2e library ' || lpad(n::text, 2, '0'), 'low', 2.1, '2098-01-01'
  FROM generate_series(1, 26) AS n
ON CONFLICT DO NOTHING;

INSERT INTO findings (tenant_id, asset_id, vulnerability_id, cve_id, source, tool_name, rule_id, title, message, severity,
                      fingerprint, first_detected_at, last_seen_at, created_at)
SELECT v.tid, v.app, c.id, c.cve_id, 'dast', 'nuclei', lower(c.cve_id), 'E2E library ' || right(c.cve_id, 2),
       'Verbose error page', 'low', 'e2e-library-' || c.cve_id, now() - interval '1 day', now() - interval '1 day', now() - interval '60 days'
  FROM v, vulnerabilities c
 WHERE c.cve_id ~ '^CVE-2099-3[0-9][0-9]$';

WITH a AS (
  INSERT INTO threat_alerts (tenant_id, vuln_id, title, severity, level, tier, ets, confirmed_assets, event_at, source_at)
  SELECT v.tid, c.cve_id, c.title, 'low', 'listed', 'confirmed', 10, 1, now() - interval '30 days', now() - interval '30 days'
    FROM v, vulnerabilities c
   WHERE c.cve_id ~ '^CVE-2099-3[0-9][0-9]$'
  RETURNING id, tenant_id)
INSERT INTO threat_alert_assets (tenant_id, alert_id, asset_id, match_kind)
SELECT a.tenant_id, a.id, v.app, 'confirmed' FROM a, v;

INSERT INTO scans
SELECT (jsonb_populate_record(s, jsonb_build_object('id', gen_random_uuid(), 'name', 'Weekly check ' || lpad(n::text, 2, '0'),
        'created_at', now() - interval '30 days'))).*
  FROM v JOIN scans s ON s.tenant_id = v.tid AND s.name = 'E2E scan never run', generate_series(1, 25) AS n;

WITH p AS (
  INSERT INTO software_products (tenant_id, part, vendor, name, purl_type, purl_namespace, purl_name, source)
  SELECT v.tid, 'a', '', 'e2e-parser', 'npm', '', 'e2e-parser', 'observed' FROM v RETURNING id, tenant_id),
ver AS (
  INSERT INTO software_versions (product_id, tenant_id, raw, scheme, qualifier, edition, purl)
  SELECT p.id, p.tenant_id, '1.2.3', 'npm', '', '', 'pkg:npm/e2e-parser@1.2.3' FROM p RETURNING id, product_id, tenant_id)
INSERT INTO asset_software (tenant_id, asset_id, product_id, software_version_id, location, source, relationship, licenses, channel, confidence, evidence_class)
SELECT ver.tenant_id, v.app, ver.product_id, ver.id, 'package-lock.json', 'package', 'direct', ARRAY['MIT'], 'sbom_upload', 90, 'sbom'
  FROM ver, v;

INSERT INTO users (email, name)
SELECT 'zz-person-' || lpad(n::text, 2, '0') || '-' || :'run' || '@example.com', 'ZZ Person ' || lpad(n::text, 2, '0')
  FROM generate_series(1, 8) AS n;
INSERT INTO tenant_members (tenant_id, user_id, role)
SELECT v.tid, u.id, 'member' FROM v, users u WHERE u.email LIKE 'zz-person-%-' || :'run' || '@example.com';
SQL

log "done"
echo "E2E_USER_EMAIL=$EMAIL"
# e2e-sensor's key, of this throwaway stack: 49-sensors-list sends its heartbeat.
echo "E2E_SENSOR_KEY=$KEY"
echo "E2E_USER_PASSWORD=$OWNER_PASSWORD"
echo "E2E_TENANT_SLUG=$SLUG"
echo "E2E_LIMITED_EMAIL=$MEMBER_EMAIL"
echo "E2E_LIMITED_PASSWORD=$MEMBER_PASSWORD"
echo "E2E_SWITCH_EMAIL=$SWITCH_EMAIL"
echo "E2E_SWITCH_PASSWORD=$SWITCH_PASSWORD"
echo "E2E_SWITCH_ORG_A=E2E Switch A $RUN"
echo "E2E_SWITCH_ORG_B=E2E Switch B $RUN"
echo "E2E_INVITE_ORG=E2E Switch B $RUN"
echo "E2E_INVITE_ORG_SLUG=$SLUG-switch-b"
echo "E2E_INVITEE_EMAIL=$INVITEE_EMAIL"
echo "E2E_INVITEE_PASSWORD=$INVITEE_PASSWORD"
echo "E2E_INVITEE_TOKEN=$INVITEE_TOKEN"
echo "E2E_INVITEE_HOME_ORG=E2E Invitee Home $RUN"
echo "E2E_INVITEE_NEW_EMAIL=$INVITEE_NEW_EMAIL"
echo "E2E_INVITEE_NEW_PASSWORD=$INVITEE_NEW_PASSWORD"
echo "E2E_INVITEE_NEW_TOKEN=$INVITEE_NEW_TOKEN"
if [[ -n "${E2E_FAKE_GOOGLE:-}" ]]; then
  echo "E2E_FAKE_GOOGLE=1"
  echo "E2E_SOCIAL_NEW_EMAIL=e2e-social-new-$RUN@openctem-test.local"
  echo "E2E_SOCIAL_INVITED_EMAIL=$SOCIAL_INVITED_EMAIL"
  echo "E2E_SOCIAL_MFA_EMAIL=$SOCIAL_MFA_EMAIL"
  echo "E2E_PASSWORD_MFA_EMAIL=$PASSWORD_MFA_EMAIL"
  echo "E2E_PASSWORD_MFA_PASSWORD=$PASSWORD_MFA_PASSWORD"
  echo "E2E_MFA_ORG=E2E 2FA $RUN"
  echo "E2E_MFA_ORG_SLUG=$SLUG-2fa"
fi
echo "E2E_JOURNEY_SLUG=$JOURNEY_SLUG"
echo "E2E_JOURNEY_OWNER_EMAIL=$JOURNEY_OWNER_EMAIL"
echo "E2E_JOURNEY_OWNER_PASSWORD=$OWNER_PASSWORD"
echo "E2E_JOURNEY_NETWORK=$NETWORK"
