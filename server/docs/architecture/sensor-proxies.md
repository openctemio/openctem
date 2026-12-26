# Sensor proxies (proxy pools)

> RFC: [RFC-034](../rfcs/RFC-034-sensor-network-egress.md) §0 (amendment
> 2026-10-21). Vocabulary: [sensors.md](sensors.md). Job signing:
> [job-signing.md](job-signing.md).

A **proxy pool** is an organization's list of upstream proxies for scan
traffic. Sensors run every tool connection of a scan or retest job through
the pool from their per-task forwarder, after the forwarder's scope check, and
report what they saw; the platform scores each endpoint, quarantines dead ones
and re-admits them after a back-off. The sensor's own link to the platform
and its content downloads stay sensor-local (`SENSOR_CONTROL_PROXY`,
`SENSOR_CONTENT_PROXY`): a pushed value that is wrong would cut a sensor off.

## Which pool a job uses

| Order | Source | Applies to |
|---|---|---|
| 1 | Sensor-local veto: `SENSOR_SCAN_EGRESS=direct-only` (refuses jobs carrying a pool) and `SENSOR_SCAN_EGRESS_ALLOW` (the only upstreams it accepts) | the host operator decides; the platform cannot override |
| 2 | The sensor's assignment (`PUT /api/v1/proxy-pools/assignments/{sensor_id}`): Direct or a pool | a pool here carries the targets its `carries` value names: `public` addresses only, or **all** (a segment proxy that leads into the network); see [Where a pool leads](#where-a-pool-leads) |
| 3 | The organization default pool (`is_default`, at most one) | **public** target addresses only; private, ULA and CGNAT targets are dialed directly, so internal targets never reach an external proxy |
| 4 | none | today's behaviour |

A sensor whose owner set `SENSOR_SCAN_EGRESS=direct-only` reports the marker
`egress.host-direct@1` (not `egress.upstream@1`). If it only inherits the
organization default, the platform treats it as Direct: its scans run direct
(no `egress` member is stamped) and the sensor page shows "Direct (set on the
sensor host)". If a pool is assigned to it, its jobs wait: a pool the host refuses never
turns into a direct scan, whichever targets the pool carries. (The dispatch
decision has a hook for an organization-wide "proxy required" rule, `command.WithProxyRequirement`, but
no setting wires it: there is no such switch today.)

A disabled organization default is off: the sensors that inherit it scan
directly (it is the organization's "use proxies" switch). A disabled pool
that a sensor is assigned to stays that sensor's path with no endpoint: its
jobs carry the pool with an empty list and fail closed on the sensor
(`egress_unavailable`), and no credential is handed out, until the pool is
enabled or the sensor gets another path; Direct is only ever an explicit
choice. Shared (operator) sensors never use an organization pool.

### Where a pool leads

Only a person knows whether a pool goes out to the internet or leads into the
organization's network, so the pool stores the answer: `carries` is `public` or
`all`, with who said it and when. Until somebody has, a pool carries public
targets only and the sensor dials internal ones itself. Pools that were already
named for a sensor when this was installed keep carrying every target and show
as not confirmed. The default pool carries public targets only, whatever the
answer. An answer that lets internal targets through is in the audit log with
severity high. The console asks for a new pool, when a sensor first uses an
unanswered one, and on the pool and the sensor while one is in use; it never
chooses an answer. The API refuses to name an unanswered pool for another sensor
(`409 PROXY_POOL_REACH_UNANSWERED`), and refuses a list that adds a proxy at a
public address, or one given by name, to a pool that carries every target
without the answer in the same request (`409 PROXY_POOL_REACH_CONFIRM`). For a
pool that was in use before the update, the people who may change pools get one
notice (`ProxyPoolReachNoticeController`, hourly; `proxy_pools.reach_notice_at`).
Spec:
[proxy-pool-destination.md](../specs/proxy-pool-destination.md).

## Data model (migration `sensor_proxy_pools`)

| Table | Purpose |
|---|---|
| `proxy_pools` | `tenant_id`, `name` (unique per tenant), `enabled`, `is_default` (partial unique index: one per tenant), `strategy` (`sticky` or `priority`), `revision` (bumped on every change a sensor sees), `carries` with `carries_set_at` and `carries_set_by` (NULL: nobody has answered; migration `proxy_pool_carries`). |
| `tenants_with_proxy_pools` | One row for each organization that has or had a pool, written by a trigger on `proxy_pools` and kept when the pool is deleted. |
| `proxy_endpoints` | One row per proxy: `scheme`, `host`, `port`, `label`, `priority` (paste order), `enabled`, `credentials_encrypted` (AES-GCM under `APP_ENCRYPTION_KEY`, plaintext `{"t":tenant,"e":endpoint,"u","p"}` so a ciphertext copied to another row does not open), and the health columns (`state`, `score`, `success_ewma`, `consecutive_failures`, `probation_ok`, `quarantine_count`, totals, `handshake_ms_p95`, `last_error`, `last_ok_at`, `last_failure_at`, `quarantined_until`). Composite FK `(tenant_id, pool_id)`. |
| `proxy_sensor_assignments` | `sensor_id` (PK), `tenant_id`, `mode` (`direct` or `pool`), `pool_id`. Composite FKs `(tenant_id, sensor_id)` → `sensors` (so a sensor of another tenant, or a shared sensor with no tenant, cannot be assigned) and `(tenant_id, pool_id)` → `proxy_pools` with `ON DELETE RESTRICT` (a pool in use cannot be deleted: `409 PROXY_POOL_IN_USE`). No row: inherit. |

| `proxy_echo_observations` (migration `proxy_exit_addresses`) | `tenant_id`, `command_id`, `address`, `observed_at`: an address the test echo answered for a live `proxy_test` command. Evidence only: removed when the test finishes, pruned after a day, at most 256 per test. |
| `proxy_endpoint_exits` | `tenant_id`, `pool_id`, `endpoint_id`, `address`, `first_seen_at`, `last_seen_at`. Composite FK `(tenant_id, pool_id, endpoint_id)` → `proxy_endpoints` (`ON DELETE CASCADE`), so an exit can only name an endpoint of the same organization's pool. |

Code: `pkg/domain/proxypool` (validation, paste list, health, job egress),
`internal/app/proxypool` (service), `internal/infra/postgres/proxy_pool_repository.go`,
`internal/infra/http/handler/proxy_pool_handler.go` (console API),
`internal/infra/http/handler/sensor_egress_v2_handler.go` (sensor API),
`internal/app/command/egress.go` (delivery and the fail-closed gate).

## Console API

| Route | Permission |
|---|---|
| `GET /api/v1/proxy-pools`, `GET /{id}`, `GET /assignments` | `sensors:egress:read` |
| `POST /api/v1/proxy-pools` `{name, description, strategy, enabled, is_default, carries, endpoints_text}` | `sensors:egress:write` |
| `PATCH /api/v1/proxy-pools/{id}` `{name, description, strategy, enabled, is_default, carries}` | `sensors:egress:write` |
| `PUT /api/v1/proxy-pools/{id}/endpoints` `{text}` | `sensors:egress:write` |
| `PATCH /api/v1/proxy-pools/{id}/endpoints/{endpoint_id}` `{enabled, reset_health}` | `sensors:egress:write` |
| `PUT /api/v1/proxy-pools/assignments/{sensor_id}` `{mode: inherit|direct|pool, pool_id}` | `sensors:egress:write` |
| `POST /api/v1/proxy-pools/{id}/test` `{sensor_ids}` (1 to 3) → 202 `{items: [{sensor_id, sensor_name, command_id}]}` | `sensors:egress:write` |
| `GET /api/v1/proxy-pools/{id}/tests?command_ids=a,b,c` | `sensors:egress:read` |
| `GET /api/v1/proxy-pools/scanner-addresses` → `{items: [{address, cidr, kind, private, pool_id, pool_name, endpoint_id, endpoint_label, sensor_id, sensor_name, region, last_seen_at}], cidrs}` | `sensors:egress:read` |
| `DELETE /api/v1/proxy-pools/{id}` | `sensors:egress:delete` |

Owner and admin hold all three; write and delete are admin-only (no custom
role).

**Confirm your identity again.** Create, update, replace endpoints (or
credentials), change one endpoint, set a sensor's network path and delete a pool
all move where scan traffic goes, so each one asks the signed-in person to
confirm their identity again (`403 STEP_UP_REQUIRED`; the console opens the
confirmation dialog and sends the change again). This is part of the security
floor: it is the critical step-up tier, which no organization setting turns
off. Turning the organization default on or off is a `PATCH` of the pool
(`is_default`) and is covered. Reads, the Test button (it sends a probe, not
scan traffic) and the token-gated echo route never ask. Deleting a pool asks
every time: the server cannot tell at the route whether the pool is the
organization default, and removing the default changes the path of every
sensor that inherits it (a pool still assigned to a sensor cannot be deleted
at all). API keys and service accounts cannot make these changes. Limits: 20 pools per organization, 64 endpoints per pool, a 64 KiB list.

**Paste list.** One `scheme://[user:pass@]host:port[#label]` per line; blank
lines and lines starting with `#` are ignored; characters special in a URL
must be percent-encoded in a user name or password. The same scheme, host
and port keeps the endpoint's id and health; a removed line deletes its
endpoint; a new line starts in probation. Responses carry `has_credentials`
and `credentials_updated_at`, never a credential; `endpoints_text` shows a
stored credential as `••••`, and a line that keeps `••••` keeps it. New
credentials reset the endpoint's health. An invalid line answers
`400 INVALID_PROXY_ENDPOINT` with its line number and never repeats the line.

**Endpoint validation.** Schemes `http`, `https`, `socks5`, `socks5h`; a host
name or an IP address; port 1–65535. Refused: loopback, link-local
(169.254.0.0/16, fe80::/10, including cloud metadata), `fd00:ec2::254`,
`100.100.100.200`, `168.63.129.16`, multicast, unspecified, broadcast, 0.0.0.0/8, 240.0.0.0/4,
`localhost`, `*.localhost`, `metadata`, `metadata.google.internal`. Private
addresses are allowed: a proxy into a segment usually is one. The sensor
checks every address a host name resolves to again before it dials.

## Test

The Test button never makes the platform connect to a proxy (a platform that
dials arbitrary endpoints is an SSRF primitive, and it cannot reach a proxy
on a private network). `POST /{id}/test` queues one `proxy_test` command per
chosen sensor, pinned to it. The sensors must be sensors of the organization
(another organization's, and shared sensors, are `404`), active and online (or
late) and report `proxy.test@1` (`409 PROXY_TEST_SENSOR_OFFLINE`,
`PROXY_TEST_SENSOR_UNSUPPORTED`); a pool may be disabled and unassigned (test
before enabling). One test per pool per minute (`429`), audited as
`proxy_pool.test_requested`; the finished test is audited as
`proxy_pool.tested` with counts and failure classes only, never an address.

The command carries every endpoint of the pool (no credentials), applying to
all targets, and the platform's echo. The sensor fetches the credentials under
the command's lease as the test's task secret (the `p1` ref names the
command's own pool, which may be one no sensor uses;
[task-secrets.md](task-secrets.md)), tests each endpoint (TCP and TLS to the proxy, the
credentials, a tunnel to the echo, TLS in the tunnel and one GET) and completes
with one result per endpoint: `{endpoint_id, ok, class, handshake_ms, exit_ip,
families, port_restricted, error}`. Its attempts reach the endpoints' health
through the normal `egress-report`, which a test command may send for the pool
it names: a passing test moves a quarantined endpoint to probation and wrong
credentials quarantine it, as for a scan.

**The echo** is `GET /api/v1/proxy-test-echoes/{nonce}`, where the one path segment is `<tenant id>.<command id>.<nonce>`:
no session and no sensor key (the request leaves through a proxy the
organization chose, so it carries nothing but the one-test token in its path).
It answers the address the request came from (`{address}`, `no-store`) only
while the command is a live `proxy_test` of that tenant (acknowledged or
running) and the nonce matches the one in its payload (constant time);
anything else is `404`. It is rate limited per address. Its origin is
`PROXY_TEST_ECHO_URL`, else `SENSOR_PUBLIC_API_URL`, else `APP_URL`, and must
be an https address reachable by the proxies on a public port (not the sensor
mTLS port); without one the Test button answers `409 PROXY_TEST_UNAVAILABLE`.
`PROXY_TEST_ALT_PORT` (default 80) is the echo host's second port: a proxy
that carries 443 and refuses it is shown as port-restricted.

**What the platform accepts back.** The sensor's result is untrusted: only
endpoints of the pool are read, classes (`proxy_down`, `proxy_auth`,
`target_unreachable`, `target_refused`, `echo_failed`) and families (`v4`,
`v6`) are a closed set, the exit address must parse as an address, the time is
bounded and the error text is sanitized (one line, 200 characters, no URL user
information). The sensor refuses an echo address a proxy must never be asked to
reach (loopback, link-local, metadata) and applies its own
`SENSOR_SCAN_EGRESS_ALLOW`; a sensor set to `direct-only`, and a shared sensor,
do not serve the test.

## Scanner addresses

A target that sits behind a WAF or edge protection often blocks or challenges
a scan. The cooperative fix is that the target's owner allowlists the
addresses the scans leave from; the platform never tries to get past the
edge. `GET /api/v1/proxy-pools/scanner-addresses` lists those addresses for
the caller's organization, and Settings, Scanning, Proxies shows them in the
"Scanner addresses" card (copy buttons and ready allowlist snippets).

Every listed address is one the platform observed itself:

| Kind | Source |
|---|---|
| `proxy_exit` | A proxy endpoint's exit address, learned by the Test. The echo records every address it answers for a live test (`proxy_echo_observations`). When the test finishes, the exit address the sensor reports for an endpoint is kept (`proxy_endpoint_exits`) only if the echo saw that same address for that same test; the rest is dropped and counted in the `proxy_pool.tested` audit entry (`exits_verified`, `exits_unverified`). Listed for 30 days after it was last seen. |
| `sensor` | The client address of the organization's own active sensors as the platform saw their heartbeats and authenticated requests (trusted-proxy rule, never a header the sensor sets), for sensors seen in the last 30 days. It is the scan address when a sensor scans directly from the same host and NAT as its control connection. Shared sensors are never listed here. |
| `platform` | The egress the instance administrator published for shared sensors, for an organization allowed to use them. |

`cidrs` is the unique prefixes, sorted (an address as `/32` or `/128`).
Responses carry no credential and no endpoint host or port.

**Why only observed addresses.** An allowlist is a security control at the
target: an address in it is trusted to get past the edge. If the platform
listed an exit address a sensor (or the tool it runs) reported, a hostile or
broken sensor could make an organization allowlist any address. With the
echo rule, a listed exit is an address that really connected to the
platform's echo with the test's secret, tenant-bound token while the test
was live. What a sensor can still do is attach one observed address to the
wrong endpoint of the same test, or call the echo from its own address and
claim it as an endpoint's exit: the address listed is then that sensor's own
address, in its own organization's list. Per-endpoint echo tokens remove even
that (later work on the sensor side).

## Delivery and signing

When an organization sensor receives a scan, retest or validate job (claim-N
poll, the plain poll, a claim by id, and the claim repeat that a signing
sensor runs),
`internal/app/command/egress.go` sets the payload member on the copy it hands
out:

```json
"egress": {"mode": "pool", "pool_id": "…", "revision": 7, "strategy": "sticky",
  "applies_to": "public",
  "endpoints": [{"id": "…", "scheme": "socks5", "host": "10.0.0.5", "port": 1080, "weight": 0.81, "auth": true}]}
```

Only enabled endpoints that may carry traffic now are listed, in priority
order; `weight` is the platform's (score² when healthy, 5 % of that in
probation). The member is part of the payload, so the statement's
`payload_sha256` covers it. A member a command's creator put in the payload
is replaced or removed, also on shared sensors.

**Fail closed.** A sensor whose jobs use a pool gets scan and retest jobs
only when it reported `egress.upstream@1` and `net.confined@1` (what the
sensor reports, never what an administrator declares), and validate jobs
(stage 4 re-checks, which probe the target) only when it also reported
`egress.validate@1`, the sensor's statement that its validate executor
sends its probes through the job's pool (the safe-check's connection and the
nuclei re-verification; a probe never goes direct, and a failure of the proxy
is never read as "the target is closed"); otherwise the poll leaves them
pending (metric reason `egress_unsupported`) and a claim by id answers
`command-claimed`. The sensor drawer's network path says which of these
applies to a sensor. When every enabled endpoint of the pool is quarantined,
the scan, retest and validate jobs of a sensor that honors the pool wait
(placement reason `egress_pool_quarantined`, metric reason
`egress_pool_quarantined`; a claim by id answers a conflict) until the first
quarantine ends: the run page says which pool and until when. They are never
sent direct and, unlike before, never handed out with an empty list for the
sensor to fail (which ended runs with every host as a gap). A job waits
within its own deadline; past it, it expires like any job no sensor took. A
disabled pool, or one with no enabled endpoint, still goes out with an
empty list and the sensor fails the job (`egress_unavailable`).

## Sensor API

The pool's credentials are a task secret ([task-secrets.md](task-secrets.md)):
a claimed job whose egress member lists an endpoint that needs credentials
(or a proxy test whose pool has one) carries the ref `p1` (kind
`egress_proxy`, the pool id, consumer the forwarder) in its signed `secrets`
member, and the sensor's forwarder fetches the values once per job from the
sealed `POST /api/v2/sensor/commands/{command_id}/secrets`. Only a trusted,
key-bound lease holder gets them, for the pool recorded at claim (never the
sensor's current pool); a disabled pool gives none. The former
`egress-credentials` route is removed.

Under `/api/v2/sensor/commands/{command_id}/`, v2 HTTPS only (protocol v3 does
not carry it):

- `POST egress-report` `{lease_epoch, pool_id, endpoints: [{endpoint_id, ok, proxy_down, proxy_auth,
  target_unreachable, target_refused, handshake_ms_p50, handshake_ms_p95, last_error}]}` → 204.
  From the sensor the command is assigned to under the lease epoch in the
  body (a header is not read; while it runs and up to 15 minutes after it
  ended), at most 64 endpoints; the pool must be the one that sensor's jobs
  use now (a sensor never moves the health of another pool, even one of its
  own organization); unknown endpoints are ignored; `last_error` is sanitized
  again (one line, 200 characters, URL user information removed).

## In the sensor

sdk-go `pkg/sensorkit/egress/upstream` plugs the pool into the per-task
forwarder's dial hook: HTTP CONNECT, HTTPS (proxy certificate verified) and
SOCKS5 tunnels, always to the address the forwarder already checked. `sticky`
keeps each target host of a job on one endpoint by weighted rendezvous
hashing (removing an endpoint moves only its hosts); `priority` follows the
list. A connection the proxy failed to set up (refused, reset, a broken
reply; not a target's answer, not our credentials, not a CONNECT reply that
never came) is tried once more through the same endpoint after a random
200 to 500 ms pause, and counts against the endpoint only when that retry
fails too. Only a proxy that is down then fails over (at most once per
endpoint); a proxy authentication failure takes the endpoint out for the
job; a local breaker per endpoint opens after 3 consecutive failures, for
30 s doubling to 10 min, or for 3 s doubling to 30 s when it is the pool's
only usable endpoint (no other to fail over to). While every endpoint's
breaker is open, a new connection waits for the first one due to half-open
(at most 10 s, never past its own dial deadline) instead of failing at once;
a proxy whose back-off has grown past that fails connections at once, and
never direct. What does not use
the pool: DNS (resolved and pinned on the sensor), UDP (the forwarder
carries TCP only), content downloads and code-scan source fetches (content
path); a naabu SYN scan, tools in process, an unconfined sandbox, CI runner
mode and shared sensors refuse a job carrying a pool. An HTTP CONNECT proxy
must allow CONNECT to the scanned ports (many allow only 443); SOCKS5 has no
such limit.

## Health

Per endpoint, from sensor reports (`pkg/domain/proxypool/health.go`):

- success average: EWMA of `ok / (ok + proxy_down)`, half-weight every 20 connections;
- latency: `clamp(1 - (p95_ms - 200) / 2000)`;
- score `= clamp(0.8·success + 0.2·latency − 0.15·min(consecutive failed reports, 4))`.

| State | Enter | Leave |
|---|---|---|
| probation | new endpoint, credentials changed, health reset, or back from quarantine | 20 clean connections and score ≥ 0.6 → healthy |
| healthy | as above | score < 0.3 or 3 failed reports in a row → quarantined |
| quarantined | score < 0.3, 3 failed reports in a row, or a proxy authentication failure without success | back-off 5 min, doubling to 2 h; then eligible again in probation: the next job's real traffic is the re-probe; a success keeps it in probation, a failure quarantines it again with a doubled back-off |

Target errors (CONNECT 502/504/403, SOCKS replies 2–6) never count against a
proxy. The platform never probes a proxy itself (it cannot reach internal
proxies and would become an SSRF tool). The numbers are internal defaults,
not settings. Quarantining is audited (`proxy_pool.endpoint_quarantined`).

The proxies page does not show the state alone, because the per-connection
score averages connections and can read "healthy" while jobs end partial or
the only proxy keeps cycling through quarantine. Each pool's response
carries `recent_jobs` (its jobs that ended in the last 24 hours, and how many
lost hosts to proxy faults, from the job ledger below), and each endpoint's
health carries `last_quarantined_at` (kept across probation, promotion and
resets). The pool card shows a warning when jobs lost hosts, when a proxy
was quarantined in that window and is back, or when the pool has only one
enabled proxy (no failover); an endpoint row says when it was last
quarantined (7 days).

### Task-reported proxy faults

The per-connection report above is a separate, best-effort call; if it never
arrives (an older sensor, a transport that does not carry it, a report sent
after the 15-minute grace), a dead proxy would stay healthy while every job
through it ends partial. So the platform also reads the jobs' own results,
which it always receives:

- **What the platform handed the job.** When an organization sensor claims a
  scan, retest or validate job carrying a pool (claim-N, a claim by id and its
  repeat), the platform records, per command and lease epoch, the pool, its
  revision, `applies_to` and the endpoint ids it stamped on the delivered
  payload (`proxy_command_egress`, migration `proxy_command_egress`). The
  command's scan zone is `commands.scan_zone_id`. The record names only a
  command of the tenant held by that sensor and only endpoints of that pool.
- **The path on the job itself.** `commands.network_path` (migration
  `command_network_path`) says how the holder of a scan, retest or validate job
  reaches its targets: `direct`, `public:<pool id>` or `all:<pool id>`. It is
  written when the job is claimed, direct jobs included, and stays when the pool
  is deleted. It counts only while `network_path_epoch` equals the job's
  `lease_epoch`; otherwise, and for jobs claimed by an earlier version, the path
  is not known.
- **The job's verdict.** When the job ends, its verdict closes the record
  once (for the same sensor and lease epoch): `proxy_fault` when a completed
  job lists coverage gaps with the reason `proxy_unavailable` (or, without a
  gap list, target outcomes `failed / sensor_network_fault / proxy_unavailable`),
  or a failed job has the class `infra.egress.pool_exhausted`; `ok` for any
  other completed job. A gap whose detail says `(target_refused)` (the proxy
  answered but its rules refused the destination) is not a fault: the proxy is
  up. Target-side reasons (`blocked`, `breaker_open`, `rate_floor`, timeouts, `slots_full` (the sensor's own limit),
  unreachable, edge answers) never count, and a job that failed for another
  reason is not counted at all.
- **Attribution.** A verdict charges exactly the endpoints the platform
  recorded for that job. Nothing in a result can name an endpoint: a sensor
  that names another endpoint, or another pool, moves nothing. The pool is
  read under the command's tenant, so another tenant's jobs never reach it.
- **Rule** (per endpoint, over the verdicts of the last 30 minutes, counted
  from no earlier than its current state began, or from the end of its
  quarantine's back-off): **5 faulted jobs, or more than half of at least 5
  jobs**, quarantine it with the usual back-off. After a back-off, the first
  faulted job quarantines it again (doubled back-off). A **transient** fault
  never quarantines: a job that ended with some hosts as gaps (not one the
  pool carried nothing for, `infra.egress.pool_exhausted`) while the
  sensors' per-connection reports show the endpoint carrying tunnels since
  the window began (`last_ok_at`). It still caps the score and shows on the
  proxies page. A proxy that really fails is quarantined by the
  per-connection reports, or here once it carried nothing for the window. The score is capped at
  the share of clean jobs. Task verdicts never promote an endpoint; only the
  per-connection report does.
- **Shared endpoints.** When jobs of more than one sensor went through an
  endpoint in the window, faults from a single sensor never quarantine it:
  at least two distinct sensors must have reported faults (this also holds
  for the first faulted job after a back-off). An endpoint only one sensor
  uses keeps the rule above, so one sensor's own network problem cannot take
  a shared endpoint away from the others.
- **Alert.** A quarantine from task reports writes the audit event
  `proxy_pool.endpoint_quarantined` (severity high, `source: task_reports`,
  the faulted and total job counts, the command and reporting sensor) and a
  warning log, and counts `openctem_proxy_endpoint_quarantines_total{source="task_reports"}`;
  every verdict counts `openctem_proxy_task_verdicts_total{verdict}`.

## Threat model

| Threat | Control |
|---|---|
| Credential leak (database, API, logs, job payload) | Encrypted at rest and bound to tenant and endpoint; never in a response, the audit log, an error or the job payload; fetched per job by the trusted, key-bound lease holder only, sealed to a single-use key (task secrets); the sensor keeps them in the forwarder's memory and tools never see them (they talk to the task relay). |
| Tenant A's pool used for tenant B | Every query is tenant-scoped; composite foreign keys; credentials only for the pool the claiming sensor's tenant set for it; shared sensors never get an organization pool. |
| Proxy endpoint as SSRF (metadata, loopback, the operator's services) | Deny list at save; the sensor re-checks every resolved address at dial. Private addresses are allowed for organization sensors (the organization's own network). |
| A proxy widens what a job reaches | The forwarder checks the target (scope, pinned addresses, port and path limits) before the upstream dial and connects by the checked address; the proxy only carries an admitted connection. |
| Compromised platform points scans at an attacker's proxy | The pool is in the signed payload; the sensor-local `SENSOR_SCAN_EGRESS=direct-only` and `SENSOR_SCAN_EGRESS_ALLOW` pin what a host accepts. A signer-ledger check of the pool is later work. |
| Malicious or intercepting proxy | TLS to an `https://` proxy is verified; target TLS is unchanged (the tool decides). Third-party trust marking is later work. |
| A stolen session reroutes scans through an attacker's proxy | Every change that moves scan traffic asks for step-up (critical tier, never off), on top of the permission check and the audit. |
| Silent change | Audit on pool create/update/delete, endpoint list and credential changes, endpoint enable/disable/reset, sensor network path, quarantine. |
| Unconfined sensor goes direct | Pool jobs only to sensors reporting `egress.upstream@1` and `net.confined@1`. |
| Task verdicts poisoning another pool or endpoint | A job's verdict only charges the endpoints the platform recorded when it handed that job out (never an id from the result), once per lease epoch, for the sensor holding it; the record joins the command and the pool on the command's tenant. |
| A sensor makes the organization allowlist an address it chose | Scanner addresses list only addresses the platform observed: an exit address is kept only when the test echo saw it for the same live test (secret, tenant-bound token), and a sensor's own address is its connection's client address. Cross-tenant: tenant-scoped queries and a composite FK on the endpoint. |
| Score poisoning by a hostile sensor | A report counts only from the sensor holding the job's lease, only for the pool that sensor's jobs use now, and only up to 15 minutes after the job ended; it can never touch another organization's pool or another pool of its own organization; a sensor never uses an endpoint the platform quarantined. |

## Platform-owned egress and selection (designed)

> RFC: [RFC-147](../rfcs/RFC-147-managed-scanning-fleet.md). Nothing in this section is built unless
> stated; the pool engine above is what exists.

In a managed deployment the shared fleet's executors have no internet route. Platform pools are operator
(instance) pools whose endpoints are platform-owned egress proxies: one static, published address each, per
region and tier, run as the sensor's `egress-proxy` role (the sdk-go forwarder as a server). They are
ordinary endpoints, so the health score, quarantine and sticky slots described above select among them.

- **Per-job credentials.** Each connection authenticates with an HMAC over the command id, lease epoch and
  expiry, minted at claim. The proxy verifies it without a database call and logs the command id, so every
  connection is attributable to one job; the credential dies with the lease.
- **Selection.** Platform weight (`admin_weight x state factor x score^2`), then a sticky slot per (job,
  target host), a weighted power-of-two-choices first pick on in-flight load, a job-local breaker and
  bounded failover on proxy faults only. A target's answer (403, 429, reset, challenge) never moves traffic
  to another exit: it backs the rate off, reports a coverage gap and sets a site-block memory per (tenant,
  registrable domain) that survives address changes.
- **Reputation.** Block rate per exit address drives slow, pool-wide, audited actions (stop assigning,
  abuse review, replace), never per-target routing.
- **Never** residential, rotating-gateway, Tor or public-list proxies; vendor endpoints only for a region
  the operator does not host.

Shipped: pools, credentials, sticky slots with weighted first pick, breaker, platform score and
quarantine, exit-address verification. Designed: instance pools and offers, per-job credentials, the
`egress-proxy` role, egress evidence, site-block memory, reputation, power-of-two-choices pick.

## Not built yet

One report per job, zone pools,
tool rules (pool / direct / refuse), per-scan override,
instance pools offered to tenants, per-job exit-IP attribution (exit addresses are learned by the Test only), per-endpoint echo tokens, `dns=proxy`, a reason
on the sensor page when a sensor lacks proxy support, an organization-wide
"proxy required" switch (the dispatch hook exists, no setting wires it),
the platform sending `max_conns` per endpoint (the sensor enforces it when
sent), and
pools for reach-probe jobs (the platform does not dispatch them yet; when
it does, a probe must use the path the scans use).
