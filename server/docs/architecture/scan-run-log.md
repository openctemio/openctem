# Scan run log

A target's owner sometimes sees requests from one of the organization's addresses and asks
"is this your scan?". The run log answers it: for every scan task it keeps what the task sent
to each host, which checks it ran, and the address its traffic left from.

Status: the platform side (storage, ingest, API) is built. The console view, the sensor side that
fills the summary, and the full per-request log kept on the sensor are planned.

## What a sensor reports

A completed task's result metadata may carry the member `run_log` (version 1). Any tool or
sensor can fill it; a result without it (an older sensor) stores nothing.

```json
"run_log": {
  "v": 1,
  "tool": "nuclei", "tool_version": "3.4.2",
  "egress": {"via": "direct"},
  "checks": ["cve-2024-0001", "tech-detect"], "checks_total": 1830,
  "hosts": [
    {"host": "app.example.com", "addrs": ["203.0.113.5"],
     "requests": 512, "connections": 40,
     "first_at": "2026-12-20T08:01:02Z", "last_at": "2026-12-20T08:09:40Z",
     "status": {"2xx": 300, "3xx": 10, "4xx": 150, "5xx": 2, "error": 50},
     "checks_total": 1830}
  ],
  "hosts_total": 1
}
```

- `egress.via`: `direct` (from the sensor host's own address) or `proxy` (through the
  organization's proxy pool, with `egress.endpoints`: the endpoint ids that carried the traffic).
- `checks`: the ids of the checks the task ran (template, rule or probe ids), once per task.
  Ids only: never template bodies, requests, URLs with query strings, headers or responses.
- One row per host the task sent requests to; a host's `checks_total` says when it got a smaller
  set than the task.

Parsing (`pkg/domain/runlog`) is defensive: at most 2000 hosts (`hosts_total` counts all), 5000
check ids (letters, digits and `. _ : / -`, at most 128 characters), 16 addresses per host; counts
clamped to [0, 10^9]; times outside the task's own window (start to completion, plus 5 minutes) are
replaced by the window's edges; host names are cut to their host part and cleaned. A host that is
none of the task's targets (a redirect or a crawl left them) is kept and marked `outside_targets`,
never dropped.

## Where the traffic left from

The address is decided by the platform, never taken from the sensor, for the same reason the
Scanner addresses list only shows observed addresses ([sensor proxies](sensor-proxies.md)): a
sensor must not be able to plant an address the organization then trusts, or clear itself with one.

| `via` | Address shown |
|---|---|
| `direct` | The client address the platform saw on the request that completed the task (trusted-proxy rule, `pkg/httpsec`). |
| `proxy` | The verified exit addresses (`proxy_endpoint_exits`) of the endpoints the task used, kept only when the platform handed the task those endpoints (`proxy_command_egress`). |
| `shared` | A platform sensor ran the task: neither its id nor its address is kept for the organization; the published platform egress applies. |
| `unknown` | The sensor did not say. |

A sensor that reaches the platform through another route than its scan traffic (a separate proxy
for its control connection) shows the control connection's address. No third-party address
service is ever called.

## Storage

Two organization-scoped tables (migration `scan_run_log`):

- `scan_run_logs`: one row per task (tool, version, how the traffic left, the seen address, the
  proxy endpoint ids, check ids, counts, start and completion).
- `scan_run_log_hosts`: one row per task and host (addresses, requests, connections, first and last
  request, response classes, checks count, outside-targets mark).

Rows are written once per task when it completes (a replayed completion writes nothing), off the
request path. There is no foreign key to `commands`, so archiving old commands never removes a run
log. A row is about 250 bytes per host and up to about 30 KB per task with a full check list
(compressed). Retention: kept 400 days, then moved to history tables by the commands archive job
(planned), never deleted.

## Reading it

| Route | Gate | What |
|---|---|---|
| `GET /api/v1/scan-runs/{id}/run-log` | `scans:read`, scans module | The run's tasks and a page of host rows, most requests first (`limit` at most 1000, `offset`). |
| `GET /api/v1/scan-runs/lookup?q=&from=&to=` | `scans:read`, scans module | "Was this us?": the tasks that sent requests to one host or address, or whose traffic left from that address, in the window (default 7 days, at most 90; at most 100 matches of each kind). |

- Another organization's run is not found; a lookup only ever reads the caller's organization.
- Tasks about a finding (retests, validation) follow the runs list: they are left out of a lookup for
  a caller without `findings:read` or with a restricted data scope, and a run about a finding is
  read under the finding's rules.
- The lookup takes one host name or one IP address; no wildcard, prefix or pattern search.
- Every sensor-reported value is shown as text.

## Planned

- Console: a Run log tab on the run page and a "Was this us?" lookup in the scans area.
- Sensor: the core fills the summary from what its egress forwarder counted per host, tools add
  their check ids (nuclei and httpx first).
- Full per-request log kept on the sensor (time, method, host, path without query, check id,
  status; no bodies; secrets removed), 30 days by default, uploaded on request for one task
  (signed, audited, step-up to download).
