# Scan run log

A target's owner sometimes sees requests from one of the organization's addresses and asks
"is this your scan?". The run log answers it: for every scan task it keeps what the task sent
to each host, which checks it ran, and the address its traffic left from.

Status: storage, ingest, API and the console views are built. The full per-request log kept on the
sensor is planned.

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
- `checks_not_run` (optional): the checks that say nothing about a host,
  `[{"check": "<id>", "hosts": ["<host>"]}]`: not every request of theirs to it was answered. Without
  `hosts` the check could not leave the sensor at all; it is then not in `checks`.
  `checks_not_run_total` counts all, above the list when it was cut. An empty list says that every
  check was answered; no list, that the sensor cannot tell. What it means for closing findings:
  [finding-closure.md](finding-closure.md). The run log shows how many could not be sent.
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
| `GET /api/v1/scan-runs/{id}/log` | `scans:read`, scans module | The run's tasks and a page of host rows, most requests first (`limit` at most 1000, `offset`). |
| `GET /api/v1/scan-runs/lookup?q=&from=&to=` | `scans:read`, scans module | "Was this us?": the tasks that sent requests to one host or address, or whose traffic left from that address, in the window (default 7 days, at most 90; at most 100 matches of each kind). |

A lookup answers one of four things (`answer`), and also answers for hosts that did not respond:

| `answer` | When |
|---|---|
| `yes` | At least one task matches. |
| `likely` | "Probably us": a scan job for this host ran at that time, and no connection was recorded. The job, its sensor and the sensor's address are listed. |
| `no` | No task matches, every task that could contact a target and ran in the window is fully recorded and visible to the caller, and none had the host among its targets. |
| `not_recorded` | No task matches, but one could have; or the host is outside the caller's data scope (`limited`). |

A task "has no full run log" (`unrecorded_tasks`) when a sensor took it and it has none (a run from
before this feature, an older sensor, a task still running, failed or timed out), when its log names
no host, or when it reached more hosts than are kept. For an address, a task also counts when a host
row lacks its addresses or is at the limit of 16 (`scan_run_logs.addrs_partial`, written with the
run log); `unknown_source_tasks` counts recorded tasks whose
own address is not known (a platform sensor, a proxy without a verified exit). Tasks of passive tools
(`stage.ToolNetwork`: certificate logs, resolvers) send a target nothing and never count; a tool the
catalog does not know does. `limited` says tasks about findings were left out for this caller. A
run's own read carries the same `unrecorded_tasks`.

A run log names the hosts a connection reached. A host that did not respond is known from the job's own
target list: the host, an address, a range, a wildcard, or a name the inventory resolves to the address. A
job counts from when a sensor took it to its end, or to now while it runs; failed and canceled jobs count
too, a job no sensor took does not. `unplaced_tasks` counts jobs whose list cannot be read, names a parent domain of the host, or names only
addresses where the question names a host (or the reverse) with nothing that links the two; the answer is
then never `no`. A job without a run log shows the sensor's address only when the organization has no proxy
pools; otherwise the route is `unknown`, never guessed.

A job that a sensor took and gave back to the queue (a lost lease, a restart, a closed scan window) keeps no
times of that sensor and no record of what it sent. If it may have been taken in the window it counts in
`unrecorded_tasks`, and in `unplaced_tasks` when its targets may hold the host, so the answer is
`not_recorded` until a match is found. A sensor that refused the job did not start it, so a refusal does not
count, except for one that its owner stopped while it ran (`kill_switch`) or whose rule is not known. A run's
own read does not count jobs given back.

One lookup reads the targets of the newest jobs first and stops after 200,000 targets or 10 seconds. Then
`incomplete` is true and the answer is never `no`; a shorter time is read in full. It is also true when a job was
removed during the lookup. `unplaced_tasks` depends on
the host asked about, so it leaves out tasks about findings for a caller who may not see them.

The count reads one organization's tasks by when they ended (`idx_commands_run_log_coverage`).

The lookup answers several questions of one caller in one read (`runlog.Service.LookupMany`, up to 500, in their
order, with the newest match of each kind and the number found). The times asked about may cover at most 90
days together. This is a sum: overlapping times count once and the time between them does not count, so questions
may be months apart. The read of the jobs still covers the whole span with the time between; when it holds more
jobs than one lookup reads, every answer without a match is `not_recorded` with `incomplete`. The route asks one
question with the same code, so both answer alike:

1. The jobs of the whole span, from the earliest to the latest time asked about, without their targets: one read
   of the newest 200,000 jobs, in at most 5 seconds. `runlog.WindowJob` decides for each question which of them
   were in its window and how completely they are recorded.
2. The recorded matches of all questions: one read by host or address, one by source address. They are read after
   the jobs: a run log saved in between is then a match, never a recorded job without one.
3. The targets of the jobs that a question without a match still needs, newest first. `runlog.Matcher` looks each
   target up among all questions instead of comparing it with each.

At most four lookups run at one time in one API process, two of one organization, as each may hold the jobs of its
span in memory. One more is not queued: the route answers 429 with `Retry-After` and `details.reason`
`lookups_running`. The page then keeps loading and asks again at that time, at most three times, before it says that
many lookups are running and offers Retry.

The pentest campaigns of the caller limit all questions alike. The jobs about a pentest finding the caller may not
see are not among the jobs read in step 1, so they are in no count and in no match, and the recorded ones are left
out of step 2. Step 1 also tells when the hidden tasks ran: their times and nothing else. Only
the questions with such a task in their window get `limited`, whatever host they ask about, and are then
`not_recorded` instead of `no`.

The limits of one lookup (200,000 targets, 10 seconds) hold for all questions together. When only targets were
left unread, just the questions whose window has such a job become `incomplete`: without a match the answer is then
`not_recorded`, which means "not checked in full", never `no`.

- Another organization's run is not found; a lookup only ever reads the caller's organization.
- Tasks about a finding (retests, validation) follow the runs list: they are left out of a lookup for
  a caller without `findings:read` or with a restricted data scope, those about a pentest finding
  also for a caller who may not see it by its campaign (`limited` is then true), its jobs without a run log included, and a run about a
  finding is read under the finding's rules, its pentest campaign included.
- A caller with a limited data scope sees host rows and lookups only for hosts in their scope
  ([target names in scans and runs](scan-run-names.md)).
- The lookup takes one host name or one IP address; no wildcard, prefix or pattern search.
- Every sensor-reported value is shown as text.

## In the console

- A run's sheet (Scans, Runs) has a **Run log** tab: hosts (requests, first and last request,
  responses), tasks (sensor, the address the traffic left from) and the checks each task ran. It says
  how many tasks have no full run log, and tells a run that was not recorded from one that sent
  nothing.
- **Was this us?** (`/scans/lookup?host=&from=&to=`): one host or address and a time span. A pasted URL is cut to its
  host in the browser; its path and query are never sent. A match opens the run on its Run log tab.
- Times are shown to the second in the viewer's time zone, which is named with its UTC offset, because
  they get compared with somebody else's log.

## Planned

- Full per-request log kept on the sensor (time, method, host, path without query, check id,
  status; no bodies; secrets removed), 30 days by default, uploaded on request for one task
  (signed, audited, step-up to download).
