# Monitoring and alerting (operators)

How the operator of an OpenCTEM installation learns that the running platform
is broken (API down, errors, full disk, stuck queues, failing backups) through
Telegram and/or Slack, with a runbook for every alert.

This is about the platform itself. What a tenant is told about its own data
(new findings, SLA breaches) is the notification system
([architecture/notification-system.md](../architecture/notification-system.md)).

## How it fits together

```
  OpenCTEM stack (compose network)                monitoring stack (deploy/observability)
  ┌───────────────────────────────┐   scrape      ┌───────────────────────────────┐
  │ api  /metrics (bearer token)  │◄──────────────│ prometheus  rules, 15d, 2GB   │
  │ ui   /login                   │◄── probe ─────│ blackbox    /health, /login,  │
  │ gateway  https://…/login      │◄── probe ─────│             public URL + TLS  │
  │ postgres ◄── postgres-exporter (pg_monitor)   │ node-exporter  host           │
  │ redis    ◄── redis-exporter                   │ cadvisor       containers     │
  └───────────────────────────────┘               │ alertmanager ──► Telegram     │
                                                  │                ──► Slack      │
                                                  │ grafana (optional)            │
                                                  └───────────────────────────────┘
```

- **The API** serves Prometheus metrics at `GET /metrics` on its own port. It
  answers 404 unless the request carries `Authorization: Bearer
  <METRICS_TOKEN>` (constant-time compare), and the gateway refuses `/metrics`
  for everyone, so the endpoint is reachable only from inside the deployment.
- **Errors in logs** are counted by the API itself
  (`openctem_log_records_total{level,component}`, WARN and ERROR, before
  sampling) and panics by `openctem_panics_recovered_total{where}`. There is no
  log pipeline: the alert says which component, the container log has the
  detail (`docker logs <api container> | grep level=ERROR`).
- **Exporters** cover what the API cannot see: the host (disk, memory, OOM
  kills), containers (restarts, OOM, memory limits), Postgres, Redis, and
  synthetic probes of the health check, the sign-in page and the public URL
  (including its TLS certificate).
- **Alertmanager** groups, deduplicates and routes alerts to Telegram and
  Slack, sends a message when an alert resolves, and holds silences.

## Install (Docker Compose)

Everything is in `deploy/observability/`. It joins the network of the running
OpenCTEM compose stack and publishes nothing on a public interface.

1. Set the API's metrics token. In the stack's `.env` and on the `api`
   service: `METRICS_TOKEN=<openssl rand -hex 32>`. Restart the API.
2. The exporter's database role (least privilege: `pg_monitor`, no table
   access, at most 3 connections) is created for you: the
   `postgres-monitor-role` one-shot service applies
   `deploy/observability/postgres/monitor-role.sql` on every `up`, with the
   password from `OBS_PG_MONITOR_PASSWORD`, as the Postgres superuser
   (`DB_SUPERUSER` and `DB_SUPERUSER_PASSWORD` from the stack's `.env`, else
   `DB_USER` and `DB_PASSWORD`). The script is idempotent (it creates the role
   only when missing and otherwise resets its password), the password is never
   printed, and the exporter starts only after it succeeded. To apply it by
   hand:

   ```bash
   docker compose exec -T postgres psql -U openctem -d openctem \
     -v pw="$OBS_PG_MONITOR_PASSWORD" -f - < deploy/observability/postgres/monitor-role.sql
   ```

3. Put the settings in the same `.env` (secrets only there, never in the
   repository):

   | Variable | Meaning |
   |---|---|
   | `METRICS_TOKEN` | Same value as the API's. Required. |
   | `ALERT_TELEGRAM_BOT_TOKEN`, `ALERT_TELEGRAM_CHAT_ID` | Telegram receiver: a bot from @BotFather, added to the group; the chat id is a number (negative for a group). |
   | `ALERT_SLACK_WEBHOOK_URL` | Slack receiver: an incoming webhook of the alert channel. |
   | `OBS_PG_MONITOR_PASSWORD` | Password of `openctem_monitor`. |
   | `REDIS_PASSWORD` | The stack's Redis password (already there). |
   | `OBS_PUBLIC_URL` | The URL users open, e.g. `https://openctem.example.com`. |
   | `OBS_PUBLIC_PROBE_MODULE` | `http_2xx` for a public CA; `http_2xx_internal_ca` when the gateway uses its internal CA. |
   | `OBS_APP_NETWORK` | The stack's docker network (default `openctemio_openctem-network`; `openctem_openctem` with the Compose overlay below). |
   | `OBS_API_UPSTREAM`, `OBS_WEB_UPSTREAM` | Defaults `api:8080`, `ui:3000`. The shipped Compose stack's web service is `web`: add `-f deploy/observability/docker-compose.openctem.yml`, which sets `web:3000` and the network above. |
   | `OBS_TEXTFILE_DIR` | Host directory of `*.prom` status files (backups), default `/var/lib/node_exporter/textfile`. |
   | `OBS_CONTAINER_REGEX` | Containers watched for restarts/OOM, default `openctemio-.*\|openctem-sensor.*`. |
   | `OBS_RETENTION_TIME`, `OBS_RETENTION_SIZE` | Defaults `15d`, `2GB`. |
   | `OBS_GRAFANA_ADMIN_PASSWORD` | Required only with the `grafana` profile. |

   Either receiver may be left out; with neither, alerts are only visible in
   the Alertmanager UI.

4. Start it:

   ```bash
   docker compose -p openctemio-obs --env-file .env \
     -f deploy/observability/docker-compose.yml --profile observability up -d
   # dashboards too: add --profile grafana
   ```

5. Report backups (see [BackupStale](#backupstale)) and
   [test the alert path](#test-the-alert-path).

UIs, bound to 127.0.0.1 on the host (use an SSH tunnel, e.g.
`ssh -L 9093:127.0.0.1:9093 host`): Prometheus `:9091`, Alertmanager `:9093`,
Grafana `:3001` (dashboard "OpenCTEM operations"; its Dispatch row shows the queue by stage and wait reason, claim latency, the wait until claimed by class, claims and skipped candidates, and how many tenants wait).

Memory: the containers are capped at 512M (Prometheus), 192M (cAdvisor), 64M
each (Alertmanager, node-exporter, postgres-exporter), 32M each
(redis-exporter, blackbox): under 1 GiB of limits, about 150 MiB in use on a
small install (Prometheus grows with retention, within its 2 GB disk cap).
Grafana adds up to 384M (about 200 MiB in use).

Validate a change to the configuration with
`deploy/observability/test/check-config.sh` (promtool, rule unit tests,
amtool), which CI also runs.

Kubernetes: the Helm chart has the same alert rules and a ServiceMonitor for
the API (`monitoring.*` values of the `openctemio/helm-charts` chart).

## Security

- No monitoring UI or exporter is published on a public interface or routed
  by the gateway. The UIs bind to 127.0.0.1 and have no login of their own
  (Grafana has one); anyone with a shell on the host can read them.
- The metrics token, the Telegram bot token and the Slack webhook URL come
  from the environment and are written at start to 0400 files on a tmpfs
  inside the container; they are never in the rendered configuration, the
  repository or the alert text.
- The Postgres exporter connects as `openctem_monitor` (`pg_monitor` only).
- node-exporter mounts the host root read-only and cAdvisor reads the docker
  socket: both are root-equivalent on the host. They are on the internal
  network only, with read-only filesystems and `no-new-privileges`.
- **What an alert contains.** Metric labels are infrastructure vocabulary
  only: job, instance, component, controller, probe, reason, container name.
  No metric carries a tenant, user, sensor or run id, an email, or a target
  host (the API's label tests enforce this, and HTTP metrics label the route
  pattern, never the URL path). Alert text is counts, ratios and durations.
  Telegram and Slack are outside the platform, so this is a rule for anyone
  adding a metric or an alert.

## Metrics the API exposes

Besides the Go runtime and process metrics:

| Metric | Labels | What |
|---|---|---|
| `http_requests_total`, `http_request_duration_seconds`, `http_response_size_bytes` | method, path (route pattern or `unmatched`), status | Every answer, including panics (500), rate-limit refusals (429) and limit refusals. |
| `openctem_panics_recovered_total` | where (`http`, `controller:<name>` for a background controller run, or the background task) | Panics caught by a recover(). A recovered controller run counts as a reconcile error and runs again on its next tick; the log line `background task panicked` carries the task name and the stack. |
| `openctem_log_records_total` | level (warn, error), component | Log records written, before sampling. |
| `openctem_auth_login_failures_total` | reason (invalid_credentials, locked, suspended, other) | Refused password sign-ins. |
| `openctem_signup_events_total` | kind (account_created, organization_created, access_requested), source (the sign-up path) | Sign-up events recorded for the console's sign-up feed. |
| `openctem_signup_burst_alerts_total` | dimension (ip_prefix, email_domain), kind | Sign-up burst alerts raised. The prefix or domain is in the console admin audit log, never a label. |
| `openctem_automation_runs_total`, `openctem_automations_auto_paused_total` | status | Finished automation runs; automations paused after repeated failures. |
| `openctem_audit_entries_late_total` | - | Failed tries to write an audit entry of report intake that has waited for more than about eight minutes. The entry is kept and tried again; a steady rise means the database refuses or does not answer these writes: see the log line "audit entry still waits to be written". |
| `openctem_notification_dead_letters_total` | where | Notifications the outbox gave up on after their retries: one channel (`channel`) or the whole event (`entry`). |
| `openctem_suppression_rule_hits_total` | applied_by (ingest, approval, other) | Findings decided by an approved suppression rule: new findings a rule matched as they arrived, and open findings it closed when approved. Counted once per finding; no tenant or rule label (the per-rule breakdown is the `finding_suppressions` table). A sudden rise from `ingest` is a noisy rule. |
| `openctem_db_read_timeouts_total` | read (`findings`, `finding_groups`, `finding_export`, `assets`, `components`, `scope_matches`, ...) | Interactive reads (lists, counts, stats, facets, groups, export pages) stopped by their statement timeout and answered `503 QUERY_TIMEOUT`. A steady rise for one read names the filter or grouping that needs an index or a precomputed figure (`docs/architecture/list-query-contract.md`, "Timeouts"). |
| `openctem_web_client_errors_total` | kind | Errors reported by browsers (when the web reporter is enabled). |
| `openctem_sensors`, `openctem_sensors_config_health`, `openctem_sensors_sdk` | kind (platform, tenant), health / config_health / status | Active sensors, platform-wide counts. |
| `openctem_sensors_unhardened` | kind (policy_none, pin_none, tools_unconfined, network_unenforced, bearer_key) | Active tenant sensors by unhardened reason (a sensor with several reasons counts under each). |
| `openctem_commands`, `openctem_command_oldest_pending_seconds` | state | Sensor command queue. |
| `openctem_command_queue_depth` | stage (catalogue id, `none`, `other`), tool (platform tool, `_custom`, `none`), class (priority), wait (`ready`, `host_busy`, `scheduled`) | Pending, unexpired commands by lane-ish key and why they wait: `ready` waits for an eligible sensor with a free slot, `host_busy` for another command of its tenant on the same host, `scheduled` for its scan window. |
| `openctem_command_queue_tenants`, `openctem_command_queue_top_tenant_pending` | | Tenants with pending commands, and the pending count of the busiest one (fairness without tenant identity). |
| `command_claim_duration_seconds` | mode (`claim`, `claim_n`) | How long a sensor's claim takes on the platform. |
| `command_claim_wait_seconds` | class | How long a claimed command waited from due to claimed. |
| `command_claims_total` | mode (`claim`, `claim_n`) | Commands claimed, one per command (the poll's `claim_n` included). |
| `command_claim_skipped_total` | reason (`local_policy`, `no_slot`, `scope_changed`, `window_hold`, `program_hold`, `taken`) | Poll candidates not handed out, by why they wait. |
| `command_host_splits_total` | none | Pending commands split at claim time because some of their hosts were busy: the targets on free hosts started, the others waited in a new command of the same step (at most 3 splits per command). |
| `openctem_scan_runs_open`, `openctem_scan_runs_past_deadline` | | Open scan runs and those the reaper should have ended. |
| `openctem_outbox_entries`, `openctem_outbox_oldest_pending_seconds` | status | Notification outbox. |
| `openctem_ai_queue_runs`, `openctem_ai_queue_oldest_waiting_seconds` | lane (`one`, `chosen`, `automatic`), state (`waiting`, `running`) | AI triage runs that wait or run, and how long the longest has waited. |
| `openctem_team_rule_failures_total` | step (`rule`, `asset_groups`, `current`, `remove`) | Passes over the rules that fill a team that could not finish. The team keeps its assets; the next pass (at most 30 minutes later) tries again. Alert when it keeps rising: a team may then also keep assets it should lose. |
| `openctem_ai_triage_runs_total` | outcome (`completed` or the failure code) | AI triage runs that ended. |
| `openctem_ai_calls_in_flight` | | Places at AI models each replica holds now. Sum it over the replicas. |
| `openctem_schema_version`, `openctem_schema_dirty` | source (applied, shipped) | Database migration state. |
| `openctem_build_info` | version, commit | Running build. |
| `openctem_ops_collector_up` | | 1 when the platform-wide counts above were read. They are read with a few aggregate queries at most every 30 s, whatever the scrape rate. |
| `go_sql_*` | db_name | API connection pool. |
| `ingest_queue_depth`, `ingest_jobs_processed_total`, `ingest_v2_requests_total` | outcome … | Result ingestion. |
| `openctem_ingest_v2_commit_integrity_total` | `result` (`single`, `manifest`, `digest_only`, or a refusal code) | How sensor reports proved completeness at commit. A rise in `count_mismatch`, `hash_mismatch` or `report_hash_mismatch` means a broken or hostile sensor (or a middlebox altering bodies): find it in the sensor's reports. |
| `openctem_ingest_queue_oldest_seconds` | `lane` (`urgent`, `interactive`, `bulk`) | Import lag: how long the oldest claimable ingest job has waited (0 = none). Alert when `bulk` stays above 300 s for 10 min (warning) or above 1800 s (critical); depth alone does not say how far behind imports are. |
| `openctem_controller_reconcile_errors_total`, `openctem_controller_last_reconcile_timestamp_seconds` | controller | Background controllers. |
| `openctem_security_audit_chain_breaks_total` | reason | New breaks of the audit log hash chain. |
| `openctem_signer_refusals_total` | reason (`out_of_ledger`, `tier_exceeds_ledger`, `target_excluded`, rate limits, malformed statements) | Job statements the job signer refused (RFC-040 §5.11 A10). |
| `openctem_signer_ledger_feed_total` | kind (widen, narrow, sync), outcome (applied, refused, unavailable) | Scope changes sent to the job signer's ledger. |
| `openctem_redis_*` | | Redis client and rate limiters. |

## Test the alert path

Send a test alert straight to Alertmanager; it reaches every configured
receiver within `group_wait` (30 s), and a "RESOLVED" message follows once it
is ended (within `group_interval`, 5 min):

```bash
AM=http://127.0.0.1:9093
now=$(date -u +%Y-%m-%dT%H:%M:%SZ); later=$(date -u -d '+10 min' +%Y-%m-%dT%H:%M:%SZ)
curl -s -XPOST -H 'Content-Type: application/json' $AM/api/v2/alerts -d "[{
  \"labels\": {\"alertname\": \"MonitoringTest\", \"severity\": \"warning\", \"component\": \"platform\"},
  \"annotations\": {\"summary\": \"Test alert from the operator\"},
  \"startsAt\": \"$now\", \"endsAt\": \"$later\"}]"
# end it:
curl -s -XPOST -H 'Content-Type: application/json' $AM/api/v2/alerts -d "[{
  \"labels\": {\"alertname\": \"MonitoringTest\", \"severity\": \"warning\", \"component\": \"platform\"},
  \"endsAt\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"}]"
```

No message: `docker logs openctemio-obs-alertmanager-1` names the failing
integration (wrong token, webhook or chat id); see
[AlertDeliveryFailing](#alertdeliveryfailing).

## Routing, silences, maintenance

- Alerts with the same name and severity are sent as one message
  (`[FIRING:3] WARNING SensorsOffline`). A firing alert is repeated every hour
  (critical) or 12 hours (warning) until it resolves; resolving sends one
  message.
- The critical level of an alert hides its warning level. While `ApiDown` or
  `PostgresDown` fires, every alert computed from the API's metrics
  (`component=api`) is held back: they are consequences.
- Before planned work, silence in the Alertmanager UI (New silence, matcher
  e.g. `alertname=~"ApiDown|WebDown"`, a duration and a comment), or:
  `docker compose -p openctemio-obs exec alertmanager amtool silence add alertname=ApiDown --duration=30m --comment="deploy" --alertmanager.url=http://127.0.0.1:9093`.

## Alert runbooks

Each alert links here. Severity: **critical** = act now (outage or data at
risk), **warning** = act today.

### ApiDown

`GET /health` on the API failed for 2 minutes. Check `docker ps` (is the API
container running, restarting?), then `docker logs --tail 200 <api container>`.
A refusal to start with "database schema is behind" means migrations were not
applied (see [SchemaBehind](#schemabehind)). If Postgres or Redis is down, fix
that first.

### ApiScrapeFailing

The API answers `/health` but `/metrics` fails, so every API-derived alert is
blind. Almost always `METRICS_TOKEN` differs between the API and the
monitoring stack (the API answers 404 to a wrong token), or the API runs
without one. Set the same value on both and restart them. Prometheus
"Targets" page shows the error.

### WebDown

The web container does not serve `/login`. `docker logs <web container>`:
after a deploy, a build or module error is the usual cause; restart the web
container.

### GatewayDown

The public URL does not serve `/login` but the API and web may be fine: check
the gateway container, its certificate and DNS. Compare with
[WebDown](#webdown) and [ApiDown](#apidown).

### TlsCertExpiringSoon

A public-CA certificate expires within 14 days (warning) or 3 days
(critical): check the gateway log for renewal errors (DNS, port 80
reachability).

With `OBS_PUBLIC_PROBE_MODULE=http_2xx_internal_ca` the gateway's internal CA
issues 12-hour certificates and renews them itself, so the thresholds are 2
hours (warning) and 30 minutes (critical): renewal has stopped. Check the
gateway log and restart the gateway.

### ApiHigh5xxRate

More than 5% (warning) or 20% (critical) of API requests answer 5xx. Find the
routes: Prometheus `topk(5, sum by (path) (rate(http_requests_total{status=~"5.."}[5m])))`,
then the API log for those paths. Usually the database, a recent deploy, or a
panic ([ApiPanics](#apipanics)).

### ApiSlow

p95 latency above 2 s for 15 minutes. Check database load
([PostgresLongTransaction](#postgreslongtransaction),
[ApiDbPoolSaturated](#apidbpoolsaturated)), host CPU and memory, and the slow
lines in the API log (`slow http request`, `slow database call`; see
[logging](../development/logging.md#slow-requests-and-slow-database-calls)).

### ApiPanics

A code path panicked (a bug); the request or task failed, the process kept
running. `docker logs <api container> 2>&1 | grep -A2 "panic"` gives the
request id or task (the stack trace is logged outside production). File a
bug with the trace.

### ApiErrorLogBurst

A component logs more than 10 errors a minute. The alert names the component
(the logger's `controller`/`service`/`worker` attribute; `none` when the line
had none). `docker logs <api container> 2>&1 | grep level=ERROR | grep <component> | tail`.

### SchemaBehind

The running API ships a newer migration than the database has. Run the
migrations (`docs/deployment/safe-deploy-and-migrations.md`); in development
with hot reload the API does not migrate by itself.

### SchemaDirty

A migration stopped and a part of it may have been applied, so `openctem-migrate`
marked the database dirty. Follow
"dirty-migration recovery" in `docs/deployment/safe-deploy-and-migrations.md`.

### OpsMetricsFailing

The API cannot read its platform-wide counts (the sensor, queue and outbox
alerts are blind). The API log has `operator metrics: reading the platform
counts failed` with the database error.

### ApiDbPoolSaturated

Over 90% of the API's database connections are in use. Look for long queries
or transactions ([PostgresLongTransaction](#postgreslongtransaction)) and
request spikes; raise the pool size only once the cause is known.

### ControllerErrors

A background controller (named in the alert) fails repeatedly. The API log
lines with `controller=<name>` say why.

### The server clock ran ahead

No alert covers this yet. In the API log look for:

```text
background job lease lay in the future and was taken over: the server clock ran ahead and was set back
```

`lease` names the job and `ahead` says how far the stored time lay in the
future. The job runs again by itself, nothing has to be restarted. Find out why
the clock moved: check the time service on the host of the database and, for a
virtual machine, that only one source sets its clock. Finding imports,
notifications, ticket updates and invitation e-mails queued while the clock was
ahead run within minutes after it is set back. Work that a worker had already
started waits one more lease first (two to ten minutes), so it does not run
twice. A page check queued in that time can still wait until the clock reaches
its stored time. Known limit: when only the clock of an API host ran ahead and
the clock of the database did not, a failed finding import can also wait until
that time.

### A background job waits after a restart

A server that was killed leaves the leases of the jobs it was running for up to
5 minutes. The next server says so once per job in the API log:

```text
controller waits for its lease, held by another server
```

`name` is the job and `holder` the server that had it (host, process id and a
random part). The job starts by itself within 6 minutes; only at the first start
after the upgrade from v0.37.0 or earlier it can take up to 11. With several
servers the same line is normal at a start: another server is running the job.
After 11 minutes the server stops waiting, and the job runs at its interval.

`controller lease ends without a renewal; stopping this run` means that the
server could not reach the database for about 5 minutes. The run was ended, since
another server may take the job, and starts again at its next interval or with the
next start of a server.

Before you upgrade from v0.37.0 or earlier, stop all old servers: beside a newer
one, a job can run twice at the same time. When you go back to v0.37.0 after a
newer server was killed, wait 5 minutes before you start it, or its jobs wait for
their next interval.

### FeedStale

An enabled intelligence feed (`vulnfeed`, `kev` or `epss`, named in the alert)
has not imported successfully for longer than its window: 36 hours for the
vulnerability bundle (published hourly), 12 hours for CISA KEV (checked
hourly), 72 hours for EPSS (daily). The alert reads
`openctem_feed_last_success_timestamp_seconds{source}`, which moves only on a
successful import (a run that found nothing newer counts), never on a failed
one; `openctem_feed_failing{source}` is 1 while the last run failed. Open
Threat intel, Sync status: it shows the last error and "Last successful
import". For the bundle feed the usual causes are a publisher release that
expired or a refused signature; `releases/latest` of the bundle repository
must name a current release. The import controller also returns its failure,
so `controller=vuln-feed-import` appears in [ControllerErrors](#controllererrors)
counts and the API log warns "vulnerability corpus is stale".

### FeedFreshness

The platform's freshness watch has an open condition (the `code` label):
`data_stale` (a feed's data is older than its limit: bundle 12 hours, KEV 6
hours, EPSS 36 hours), `newest_record_old` (the newest CVE in the corpus is
older than 12 hours), `import_refused` or `import_failing` (the bundle or a
feed import is refused or keeps failing), `volume_low` (far fewer CVEs than usual for the weekday in each of the last two
24-hour windows). The administrators also get an e-mail and every
user sees a banner while data is stale. Open Scanning, Vulnerability data in
the platform console: the line at the top opens to the feed and the cause. For
`data_stale` on the bundle with a clean import, the publisher has not released
recently: check the newest release of the bundle repository. In relay mode
check the relay sensor first.

The API log line "feed freshness alert" names the feed in `source` for a
per-feed condition. `volume_low` is about the whole CVE corpus, not one feed:
its line carries `scope=corpus` with `observed_24h` and `expected_24h` (the
CVEs published in the last 24 hours and the usual count for that weekday)
instead of a source.

### SensorsOffline

Active sensors stopped sending heartbeats. The Sensors page lists them. Check
the sensor host and container (`docker logs <sensor>`), its network path to
the gateway, and the key (expired or revoked keys also stop heartbeats).

### SensorConfigImpaired

Sensors report a configuration problem (impaired or blocked): missing tools,
capabilities the platform ignored, a local policy refusing work. The Overview
tab of the sensor lists the checks that fail.

### SensorsUnhardened

Tenant sensors have run unhardened for a day. They keep working (existing
installs are not cut off); each `kind` is one reason, and the Sensors page
shows a warning on each flagged sensor and a Security posture block in its
details:

- `policy_none`: a sensor too old to read a local policy (its SDK reports
  none). Update the sensor. A sensor that reports it has no policy, and is not
  required to have one, follows the platform's signed scope and is not
  counted.
- `pin_none`: the sensor's HTTPS client trusts the system trust store instead
  of a pinned platform CA. Set `SENSOR_CA_FINGERPRINT` (shown in the install
  commands).
- `jobs_unsigned`: the sensor checks no job signature (signed jobs `off`): it
  trusts every job and refuses jobs that need platform secrets
  (`secrets_unverified`). Pair it again, or set `SENSOR_JOB_SIGNING_ROOT` to
  the platform's job-signing root (shown in the install commands); a
  self-bound sensor on a current SDK pins the signer on its first start.
- `tools_unconfined`: the sensor runs its tools without the sandbox. On a host
  without it (the sandbox is Linux only: a macOS or Windows sensor), tools that
  contact their targets are refused and only passive lookups run; move the
  sensor to Linux or its container. `acknowledged` means its operator set
  `SENSOR_SANDBOX=off`: remove it where the sandbox is available.
- `network_unenforced`: tools run without network confinement. Run the sensor
  with `SENSOR_SANDBOX_NETWORK=required` and the shipped seccomp profile.
- `bearer_key`: the sensor authenticates with a bearer key instead of a
  key-bound identity. Re-pair it:
  1. On the sensor host, stop the sensor and keep its state directory (or
     start from an empty one).
  2. Start it with only the platform URL and no API key
     (`API_URL=https://<platform>`, no `API_KEY`); it prints a pairing code
     and a fingerprint.
  3. In the console, open the Sensors page, pair a sensor and choose "Enter
     code": enter the code, check that the fingerprint matches, and approve
     (step-up). Approving a re-pair of an existing sensor replaces its key:
     its bearer key and any earlier keys are revoked.
  4. New pairings also pin the platform CA and require a local policy, so
     install one before the sensor takes network jobs (the local policy
     step of the install commands).

Alertmanager sends this alert once per `kind` and repeats it every 24 hours,
not on the warning schedule.

The posture is what the sensor reports about itself: the platform shows it and
alerts on it but never relaxes a check because of it.

### SensorSdkAdvisory

Sensors run an SDK release with a published security advisory (`versions.yaml`
`sdk.advisories`, built into the API). Upgrade them to a build with a fixed
SDK (install command on the Sensors page).

### CommandQueueStuck

A sensor command has waited over 30 minutes. Either no sensor is online for
it (see [SensorsOffline](#sensorsoffline)), its zone has no sensor, or no
sensor has the tool. Scan details show the waiting step.

### ScanRunsStuck

Open scan runs are more than 10 minutes past their deadline: the scan timeout
controller is not ending them. Check `controller=scan-timeout` in the API log
and [ControllerErrors](#controllererrors).

### IngestBacklog

More than 200 ingest jobs wait for 30 minutes: results arrive faster than the
worker imports them, or the worker stopped (`controller=ingest-worker` in the
log). Findings appear late meanwhile.

### IngestJobsDead

Ingest jobs failed every retry; their results are not imported. The log line
`ingest: job processing failed ... dead=true` has the error.

### DashboardFactsLagging

The oldest dashboard fact change mark has waited over 10 minutes: dashboards
show older numbers. Check the API log for `controller=dashboard-facts`
errors and `openctem_controller_reconcile_errors_total{controller="dashboard-facts"}`.
A large import or bulk change drains by itself; a stopped controller (lease
held by a dead replica) recovers when the lease expires.

Queue depth per organization, read-only and aggregates only (no asset or
finding data), with `psql` as any role that can read the tables:

```sql
SELECT d.tenant_id,
       count(*)                               AS marks,
       count(DISTINCT d.asset_id)             AS assets,
       min(d.marked_at)                       AS oldest_mark,
       count(*) FILTER (WHERE p.asset_id IS NOT NULL) AS parked_marks
FROM dash_dirty_assets d
LEFT JOIN dash_dirty_parked p ON p.tenant_id = d.tenant_id AND p.asset_id = d.asset_id
GROUP BY d.tenant_id
ORDER BY oldest_mark;

SELECT tenant_id, count(*) AS parked_assets, max(attempts) AS max_attempts,
       min(parked_at) AS first_parked, min(retry_after) AS next_retry
FROM dash_dirty_parked
GROUP BY tenant_id;
```

Before the queue was bounded (up to v0.30.x), a claim that could not finish in
the 30 s tick was canceled and claimed again on the next tick, forever: the
log repeated `controller reconcile failed name=dashboard-facts duration=30s
error="process dashboard dirty queue: pq: canceling statement due to user
request (57014)"` for one tenant, and its queue never shrank. The upgrade
fixes it without any action: the slow claim is split, an asset that alone
exceeds the bound is parked, and the rest drains on the next ticks.

### DashboardFactsParked

At least one asset has been parked for 30 minutes: its changes could not be
processed within the queue's bound, so its dashboard numbers are older than
the rest. Other assets are not held up. The reconcile controller retries it
on its own with a longer bound and a growing delay (up to 6 hours); the API
log has `dashboard facts: asset parked` and `parked asset still exceeds its
bound` lines with the tenant, asset, attempts and reason. Run the queries
above to see which organizations are affected.

- `lock_timeout`: another transaction held the asset's recompute lock (a
  long full run step, or a stuck session). Look for long transactions in
  `pg_stat_activity`; the retry succeeds once it ends.
- `statement_timeout`: recomputing the asset alone takes longer than the
  bound. Report it with the asset's finding count; a "Rebuild dashboard data"
  run brings its numbers up to date meanwhile.

### DashboardFactsDrift

A requested rebuild or the nightly reconciliation corrected dashboard facts
that no write had marked (`dashboard facts: drift corrected` in the API log,
with the tenant and kind). The numbers are already fixed. Drift is a bug, not
noise: a write path that bypasses the change triggers, or a recompute error.
Find which change preceded it and report it with the log line.

### OutboxLagging

The oldest notification has waited over 15 minutes: the notification worker
is stopped or every channel fails. Check the API log for the outbox worker
and the channel errors.

### OutboxDeadLetters

Notifications gave up after their retries
(`openctem_notification_dead_letters_total`, by `where`: `channel` when one
integration's retries ran out, `entry` when the event's integrations or
routing could not be read at all). The API logs each one at ERROR
("notification channel dead-lettered" / "notification dead-lettered").
Organization admins see them in the notification delivery history; usually a
channel's credentials changed.

### AutomationAutoPaused

The platform switched off an automation whose latest runs all failed. The
audit log has the event (`workflow.deactivated`, reason
`consecutive_failures`); the organization's admins fix and re-enable it.

### AutomationFailures

More than 20 automation runs failed in an hour across the platform: look for
a shared cause (an integration down, a recent change).

### AuditChainBreak

The audit log hash chain has a new break: an audit entry was changed or
removed outside the API. **Treat it as a security incident**: keep the
database as is (snapshot), find who had database access, compare with the
latest backup. The admin console shows the break. With more than 300 known
breaks the administrators are told only when their number grows: one repaired
and one new break within the same hour give no message, only the server log line
(`alert=audit_chain_break`).

### SignerOutOfLedger

**Security, critical (RFC-040 §5.11 A10).** The job signer refused a job
whose target is outside its scope ledger (`out_of_ledger`), above the tier
people approved (`tier_exceeds_ledger`) or excluded (`target_excluded`), or
whose custom template is not a version people approved
(`template_not_in_ledger`). An
honest API never asks for one: the command was written into the database
outside the API, a scope change never reached the signer, or the API is
compromised. The command failed with `SIGNER_REFUSED` and its detail names
the target.

1. Find the command: the API log line "command not signed" (outcome
   `refused`) and the signer's own log (`docker compose logs signer`, "job
   statement refused") give the organization, sensor and command ids.
2. Compare with the organization's Scoping page and with
   `openctem-signer ledger show`: is the target in effect in the database
   but not in the ledger? Then a widening did not reach the signer (see
   [SignerLedgerChangeRefused](#signerledgerchangerefused)); approve the
   entry again, which sends it.
3. If nobody created that command or scope through the console or the API,
   treat it as a security incident: keep the database as is (snapshot),
   check who had database or API host access, and keep the signer in
   `enforce`. Never import a snapshot to "fix" it without the two-person
   review in [job-signing.md](../architecture/job-signing.md#bootstrap-and-restore-the-ceremony).

### SignerRefusals

The signer refused more than five jobs in 15 minutes for another reason:
rate ceilings (`tenant_rate_limited`, `sensor_rate_limited`: a burst of
claims, or a runaway caller), `clock_skew` (the API's and the signer's
clocks disagree; check NTP on the host) or malformed statements (a bug: open
an issue with the reason). Refused jobs wait and are signed once the cause
is gone.

### SignerLedgerChangeRefused

The signer refused a scope change: a widening that did not meet its
approval rule (fewer approvals than the organization's policy or
`SIGNER_LEDGER_MIN_APPROVALS`, the requester approving their own change, a
t2 entry without approval) or a malformed change. The change was not saved
and the user got `SCOPE_LEDGER_REFUSED`. The API log line "SECURITY: the
job signer refused a scope change" has the reason. If the scope service's
policy allowed the change, the two disagree: check
`SIGNER_LEDGER_MIN_APPROVALS` and the organization's approval setting.

### LoginFailureSpike

More than 50 failed password sign-ins in 5 minutes: password guessing or
credential stuffing. Accounts lock after repeated failures; check the source
addresses in the audit log (failed sign-ins) and block them at the edge.

### SignupBurst

The API counted more sign-ups of one kind (accounts, organizations, access
requests) from one client network (/24 for IPv4, /48 for IPv6) or one email
domain than the threshold within the window (Console > Customers > Sign-ups >
Alert thresholds; defaults 10 per network and 20 per domain an hour). The
platform administrators were also emailed and the console admin audit log has
a `platform.signup_burst` row naming the prefix or the domain. Open the
sign-up feed in the console: a bot farm shows many accounts from one prefix
with throwaway domains; a company rollout shows one corporate domain (add it
to the ignored domains). Tighten the sign-up policy, block the network at the
edge, or suspend the organizations created. See
`docs/architecture/signup-activity.md`.

### RateLimitSpike

The API refuses more than 60 requests a minute for rate limits. One client
floods it (block it), or a limit is too low for real traffic (raise
`RATE_LIMIT_*`).

### WebClientErrors

Browsers report errors. `chunk_load` right after a deploy usually means
cached pages ask for assets the new build no longer has (a reload fixes it;
many reports mean the deploy left the web in a bad state). `render` or
`unhandled` are bugs in the web console.

To find the bug, read the API log lines `web client error reported`. Each
carries only fixed values, never a message, address, id or user detail:

| Field | Values |
|-------|--------|
| `kind` | `chunk_load`, `render`, `unhandled`, `other` (also the metric label) |
| `error_class` | `Error`, `TypeError`, `ReferenceError`, `SyntaxError`, `RangeError`, `ChunkLoadError`, `NetworkError` (a request that could not reach the server), `other`, or `none` |
| `route` | the page's route template, such as `/findings/[id]` (never the address); `unknown` when the report did not have that shape, `none` when absent (a page built before the field) |
| `web_version` | the web build, such as `v0.33.0`, or `dev`; `unknown` or `none` likewise |
| `origin` | what caught it: `page` (a section's error screen, the menu stayed), `app` (the root error screen replaced the whole console), `event` (an uncaught error), `promise` (an unhandled rejection), `other`, or `none` when absent |
| `place` | where it was thrown: the console's own script file with line and column, such as `0a1b2c3d.js:1:2345`; `outside` when the top of the stack is not one of the console's files (a browser extension, a script of another site), of which nothing is named; `unknown` when the report did not have that shape; `none` when there was no stack or the page was built before the field |

Group them by `route` and `web_version` (for example
`docker logs <api> 2>&1 | grep 'web client error reported'`): several
reports on one route from one build point at one bug; `NetworkError`
reports spread over many routes point at the network or the API being
unreachable, not at the console. `outside` reports that come from few
browsers are usually an extension there, not a bug in the console. A file named by
`place` is under `.next/static/chunks/` in the web image of that
`web_version`; the line and column lead to the failing code. The route,
version and place are not metric labels, so the metric stays small.

### PostgresDown

Postgres is unreachable (or refuses the exporter's login). `docker ps`,
`docker logs <postgres container>`. A full disk makes Postgres stop with
PANIC: see [HostDiskLow](#hostdisklow).

### PostgresExporterCannotConnect

The exporter process runs (so its scrape shows `up`) but cannot log in to
Postgres: `pg_up` is 0 and every Postgres alert is blind. Usually the
`openctem_monitor` role is missing or its password differs from
`OBS_PG_MONITOR_PASSWORD`. Run `docker compose ... up -d` again (the
`postgres-monitor-role` service applies the role), or apply
`deploy/observability/postgres/monitor-role.sql` by hand as in
[Install](#install-docker-compose). `docker logs <postgres-exporter>` shows the
login error.

### PostgresTooManyConnections

Over 80% of `max_connections` used. Find the holders:
`SELECT usename, application_name, state, count(*) FROM pg_stat_activity GROUP BY 1,2,3 ORDER BY 4 DESC;`

### PostgresLongTransaction

A transaction has been open over 15 minutes; it holds locks and blocks
vacuum. `SELECT pid, usename, now() - xact_start AS age, state, left(query, 80) FROM pg_stat_activity WHERE xact_start IS NOT NULL ORDER BY age DESC LIMIT 5;`
End it with `SELECT pg_terminate_backend(<pid>);` when it is not a migration.

### PostgresDeadlocks

Postgres resolved deadlocks. A few are harmless; repeated ones point at a
code path taking locks in different orders: the Postgres log has both
statements.

### RedisDown

Redis is unreachable: sessions, rate limits and caches fail. `docker logs
<redis container>`; a full disk breaks its append-only file too.

### RedisExporterCannotConnect

The Redis exporter runs but `redis_up` is 0, so the Redis alerts are blind.
Check `REDIS_PASSWORD`, `OBS_REDIS_ADDR` and, with the Compose overlay, the
datastore TLS CA mounted into the exporter; `docker logs <redis-exporter>`.

### RedisMemoryHigh

Redis is above 90% of its `maxmemory` and starts evicting. Raise the limit or
find the keys that grow (`redis-cli --bigkeys`).

### BackupStale

No successful database backup in 26 hours. The alert reads a status file the
backup job writes for node-exporter's textfile collector. Add at the end of
the backup script (atomic write, `OBS_TEXTFILE_DIR`):

```bash
dir=/var/lib/node_exporter/textfile; tmp="$dir/openctem_backup.prom.$$"
{
  echo "openctem_backup_last_exit_code $rc"
  [ "$rc" -eq 0 ] && echo "openctem_backup_last_success_timestamp_seconds $(date +%s)"
} > "$tmp" && mv "$tmp" "$dir/openctem_backup.prom"
```

(keep the previous success timestamp when a run fails, e.g. by reading it
from the old file). Then check why the backups stopped (cron, disk space,
credentials).

### BackupFailed

The last backup run exited non-zero. Run the backup script by hand and read
its error.

### BackupMetricMissing

No backup status is reported at all: the backup job does not write the status
file yet (see [BackupStale](#backupstale)), or `OBS_TEXTFILE_DIR` points
elsewhere.

### HostDiskLow

A filesystem has under 12% free (warning) or 7% (critical). When the disk
fills Postgres stops with PANIC. `df -h`, then the usual consumers:
`docker system df`, container logs, old images and build caches, backups.
Never remove the database volume.

### HostDiskFillingFast

At the current rate a filesystem fills within a day. Find what grows
(`du -xh --max-depth=2 / | sort -h | tail`).

### HostMemoryLow

Under 10% (warning) or 5% (critical) memory available. `ps aux --sort=-rss | head`;
the kernel will start killing processes ([HostOomKill](#hostoomkill)).

### HostOomKill

The kernel killed a process for lack of memory. `journalctl -k | grep -i "killed process"`
names it. If it was a platform container, check that it came back.

### HostHighLoad

Load above 2 per CPU for 30 minutes. `top`; scans running on the same host
are a common cause.

### HostClockUnsynchronised

The kernel reports the host clock as unsynchronised for 10 minutes. Sensor
request signatures allow 2 minutes of skew, so a drifting clock breaks sensor
pairing and every signed sensor request. `chronyc tracking` and
`chronyc sources` show the state; `timedatectl` shows whether NTP is on.

### HostClockOffsetLarge

The clock offset is over 30 seconds for 10 minutes. Sensors cannot pair or
call the API until it is fixed. Step the clock now with
`sudo chronyc makestep`, and add `makestep 1 -1` to `chrony.conf` so chrony
steps whenever the offset is large, not only in the first updates after boot
(a clock that ran 4 hours fast for a day went unnoticed that way). The kernel
reports only the offset it is still correcting, so a very large offset can be
capped by the kernel: treat `HostClockUnsynchronised` as the main signal and
check `chronyc tracking` when either fires.

### ContainerRestarting

A platform container restarted twice or more in 30 minutes (a crash loop).
`docker logs --tail 100 <name>` before it restarts again.

### ContainerOomKilled

A container hit its memory limit and was killed. Raise its limit or find the
leak; the container log shows what it was doing.

### ContainerMemoryNearLimit

A container uses over 90% of its memory limit for 10 minutes; it will be
OOM-killed soon.

### MonitoringTargetDown

Prometheus cannot scrape an exporter; the alerts built on it are blind.
`docker compose -p openctemio-obs ps` and the exporter's log.

### AlertDeliveryFailing

Alertmanager cannot deliver to Telegram or Slack (named in the alert). The
other channel receives this alert. `docker logs openctemio-obs-alertmanager-1`
gives the error: a revoked bot token, the bot removed from the group, a wrong
chat id, or a deleted Slack webhook.

### AlertRuleFailing

An alert rule fails to evaluate (Prometheus "Rules" page shows the error).
Fix the rule and run `deploy/observability/test/check-config.sh`.

## Built-in Health page (no monitoring stack needed)

The platform console's **Monitoring > Health** page (`/health` on the console's
site, every platform administrator role, read-only) shows service health, content packs without their files, free space of the
configured data volumes, the database size, the last successful backup,
certificate expiry and the running version. A watcher checks the same values
every `SYSTEM_WATCH_INTERVAL` (5 minutes), sets the metrics below, and tells
the active platform administrators by e-mail and the alert webhook when a check
gets worse (a standing warning is sent again after 24 hours, also across
restarts). A message that neither accepted is sent again at the next check.
**Settings > Alerts** shows whether e-mail and the webhook work: send a test
there and answer whether you saw it. A failed message writes
`alert=alert_not_delivered` with the destination and the reason to the log
(`alert=alert_sender_panic` when the sender itself failed).
Without e-mail and webhook the WARN log line (`alert=system_service`,
`system_storage`, `system_backup`, `system_backup_run`, `system_cert`,
`system_unreadable`) and the metrics are the alert. While the database is down
the platform can tell nobody, because the settings, the administrators' addresses
and the lease of the watcher are in it: that case belongs to a monitor outside
the platform, the host monitor of the installation kit or your own check of
`/ready`. After the server clock ran ahead and was set back, times stored
meanwhile do not count: a standing warning is sent once more.

| Check | Warning | Critical |
|---|---|---|
| Free space of a `SYSTEM_STORAGE_PATHS` volume | below 20% | below 10% |
| Last successful backup (`SYSTEM_BACKUP_STATUS_FILE`) | older than 26 h | - |
| Certificate (the sensor CA and `SYSTEM_TLS_CERT_FILES`) | within 30 days | within 7 days |
| Last backup run | failed | - |
| Service (Redis, web app, gateway) | - | no answer for 2 minutes |
| Sensors | - | every sensor offline for 2 minutes |
| Content packs in use | their stored files are missing | - |
| A check that gave a value before | no value for 10 minutes | - |

One sensor silent for more than 24 hours is reported to the platform
administrators once (counts only, no organization or sensor names) and once
when it is heard again; see
[silent sensor notices](../specs/silent-sensor-notices.md).

Metrics: `openctem_system_storage_free_ratio{volume}`,
`openctem_system_storage_level{volume}`, `openctem_system_database_bytes`,
`openctem_system_backup_age_seconds`, `openctem_system_backup_level`,
`openctem_system_certificate_expiry_seconds{name}`,
`openctem_system_certificate_level{name}` (levels: 0 ok, 1 warning, 2 critical).
The page holds no action: backup, restore, upgrade and key rotation stay in the
kit's command line (RFC-114).
