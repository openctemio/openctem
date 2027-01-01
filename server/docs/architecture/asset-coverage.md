# Asset coverage

Design: [RFC-093](../rfcs/RFC-093-asset-coverage.md).

Every asset gets every capability its type needs, and a pair that goes
uncovered is visible. Three parts:

| Part | Where |
|---|---|
| **Policy**: per type, the capabilities it needs, how often, the facts that must hold (`resolves`, `web_port`, `web_port_or_unscanned`, `scope_entry`, `no_named_twin`) and the type a run must produce | `configs/asset-types.yaml` (`coverage:`), read with `coverage.Rules()` / `coverage.RulesFor()` |
| **Ledger**: one row per asset, capability and vantage: state, reason, last attempt and success, outcome, next due | table `asset_coverage`, `internal/infra/postgres/asset_coverage_repository.go` |
| **Loop**: the `asset-coverage` controller (one replica, every `ASSET_COVERAGE_INTERVAL`) | `internal/app/coverage` |

## States

`due` → `queued` → `covered` | `failed`; `blocked` (scope gate, guardrail,
placement or budget; the reason names which; never a gap), `paused` (the
capability cannot run for the organization now, with a readiness reason; a
window, hold or switch), `not_applicable` (a precondition does not hold; the reason
names it). A pair is a **gap** when it applies and has gone without a success
for more than twice its cadence.

## Reconcile

For each tenant with active assets and each rule, one statement adds the
missing rows (due now, or not applicable with the failing predicate) and
flips rows whose precondition changed. A core type's rule does not apply to
its alias sub-types (an `open_port` follows its own rules, not `service`'s).
Idempotent; bound to the tenant.

## Explanation

`GET /api/v1/assets/{id}/coverage` (`assets:read`, data scope by id: out of
scope is 404): one entry per rule of the asset's type (a rule with no row is
`due` / `not_planned`), then any other ledger row of the asset (platform
checks such as `dns.dangling`, connectors).

## Planning and settlement

Each pass, per tenant, after reconciling:

1. **Settle** every finished run that holds `queued` pairs, **per target**:
   a step may end with more tasks than chunks (claim-time splits, follow-ups
   of unfinished targets), so each pair is settled from what happened to its
   own target across every task of the run (`target_outcomes`, read against
   the task's own targets). `done` → `covered` (`ok`, or `no_output` when
   the rule expects a web origin and none of the asset was observed since it
   was queued; a target the sensor reported unreached fails as
   `unreachable`); `failed` keeps its class (`unreachable`, `timeout`,
   `tool_error`, `egress_refused`); `skipped` → `blocked` with its class; a
   task without outcomes covers its targets when it completed and fails them
   with its error otherwise; the best verdict across tasks wins (a follow-up
   that finished a target covers it). The run's own unfinished targets
   (including a connector's) fail as `unfinished`; a target no task carried
   fails as `not_dispatched` with the run's error. Failed pairs are due
   again after 1 h doubled per failure (at most the cadence, at most a day);
   a run not finished after a day fails its pairs as `stalled`. A
   **target-side** outcome (`unreachable`, `timeout`: the target did not
   answer, not a sensor, tool or platform failure) is an observation, not a
   failure: the pair is `paused` with the outcome as its reason and
   rechecked after 1 day, then 3 days, then 7 days and weekly from then on
   (consecutive target-side observations; jittered). The recheck runs the
   capability again; any success makes the pair covered and clears the
   streak. The observation is **keyed by who made it**: `unreached_from` is
   `zone:<id>` when the task ran for a scan zone (any sensor of the zone sees
   the same network), else `sensor:<id>`. The streak, and with it the
   widening wait, goes on only while the same zone or sensor sees the target
   silent again (or either key is unknown); when another zone or sensor
   observes it, the streak starts over at 1, so a different vantage gets the
   short recheck. A success or another observation of the target clears
   the key. A
   paused target-side pair never counts as "keeps failing" and is not a plain
   gap: it counts as **unreachable** and raises its own alert (below), so
   the same pairs never raise two alerts. The asset's coverage entry names
   the observer (`unreached_from`) only when it is the organization's own
   scan zone or sensor; a platform sensor is never named.

   **Platform-side failures.** A failure counts against the target only
   when it is an observation of the target (`unreachable`, `timeout`,
   `edge_blocked`, `edge_challenged`, `rate_limited`). Every other outcome
   is **platform side**: the check did not run, so it says nothing about the
   target (`not_dispatched`, `stalled`, `failed` (the task failed, or every
   target of it failed the same way), `unfinished`, `tool_error`,
   `egress_refused`, `sensor_network_fault`). The rule fails closed: an
   outcome not in the observation list is platform side
   (`coverage.IsPlatformSide`). A platform-side failure grows only
   `platform_fail_streak` (its own back-off: 1 h doubled per failure, at
   most the cadence and a day) and keeps `fail_streak`, `unreached_from`
   and the target-side streak as they were; any observation of the target
   resets `platform_fail_streak`. So `fail_streak` counts only observations
   of the target, a platform failure between two target-side observations
   from the same observer neither breaks nor grows that streak, and the
   organization's `failing` count reads only pairs whose last outcome is an
   observation. The asset's coverage entry marks such a pair
   `platform_side`, and the asset page shows it as **Not checked** ("the
   scan could not run on the scanner side, so this says nothing about the
   asset"), never as failed. Platform-side failures are the operator's
   signal instead (see Gap detection).

   **Outcome revision.** Every scan command names `outcome_revision` (ctis
   `outcome.Revision`, 2). A sensor sends the classes that say why a target
   was not covered (`edge_blocked`, `edge_challenged`, `rate_limited`,
   `name_gone`, `resolver_failed`, `sensor_network_fault`) only to a
   platform that names revision 2; without it the sensor sends the closest
   revision 1 class, so a host behind an edge protection arrived as
   `tool_error` (platform side) and raised the platform-failure alert.

   **Edge protection and older sensors.** A sensor lists the hosts it could
   not fully cover in `metadata.coverage_gaps[]` (`host`, `reason`,
   `detail`) and, on a `blocked` gap, adds `edge` (`challenged` or `blocked`)
   and `vendor` (a lower-case token of at most 32 characters,
   `[a-z0-9][a-z0-9_.-]*`; the platform drops any other value and shows the
   vendor only as text). Settlement reads those gaps for a task without
   per-target outcomes too, so a host an edge protection blocked never reads
   as covered: `blocked` settles as `edge_blocked` (`edge_challenged` when
   the sensor says challenged), `rate_floor` as `rate_limited`,
   `breaker_open` as `unreachable` and `proxy_unavailable` as
   `sensor_network_fault` (platform side); `slots_full` (the sensor's own
   per-host connection limit stayed full) and `checks_unanswered` (too many
   checks got no answer to list them) settle as `unfinished`, not
   covered and never the target's doing. When per-target outcomes say
   done for a host the gaps also list, the gap wins. A gap list shorter than
   `coverage_gaps_total` leaves unknown hosts, so no target of that task is
   covered (fail closed, outcome `unfinished`). The vendor of an edge outcome
   (from the gap or from `target_outcomes[].vendor`) is stored in
   `asset_coverage.last_edge_vendor`, rewritten by every settlement (a later
   success clears it), and served on the asset's coverage entry as
   `last_edge_vendor`. The run's task list serves `edge` and `vendor` on each
   gap. The console shows such a pair as "Not covered: stopped by edge
   protection (vendor)" or "rate limited", never as clean, with links to the
   fixes (allow the scanner addresses, use another proxy pool, lower the scan
   rate). Auto-resolve of findings already refuses to close on a host named
   in a gap.

   The migration that added the column
   moved the streak of pairs whose last outcome was a known platform-side
   failure into it (`dns.*` and the connector capability keep their own
   rules).
2. **Plan**, when the organization has automatic coverage on (Scoping >
   Settings, `auto_coverage`; default on, except while the scan approval
   mode in force is Strict, until the organization turns it on): for
   each stage capability of the policy (never an intrusive one; platform
   checks run on their own schedule), take up to 200 pairs whose time has
   come (priority, then oldest): `due`, `failed` after its back-off,
   `covered` past its cadence, `blocked` past its recheck time. When one of
   them is due now, the batch also takes pairs due within the next tenth of
   the cadence (at most an hour), so one run carries them instead of several
   one-target runs; when none is due now, nothing starts. All within the
   tenant's daily budget
   (`ASSET_COVERAGE_DAILY_BUDGET`, default 5000 attempts per 24 h), and call
   `scan.Service.StartCoverage`: the targets pass the one dispatch gate as
   the system (scope entries only) at the capability's tier; refused targets
   become `blocked` with the gate's code (rechecked after 6 h); the rest run
   on the tenant's reused ad-hoc scan "Continuous coverage: <capability>"
   (tag `auto-coverage`) with the stage's default tool, and become `queued`.
   While that scan still has an active run the batch waits (one run per
   capability and tenant at a time: back-pressure). Refused targets are
   blocked in that case too, so the next pass does not offer them again; only
   the allowed ones wait. Exploration and the page
   monitor start runs on the same scan; each run takes the targets its own
   caller wrote (the trigger uses the scan as built, never a reload by id),
   so a batch never runs, or settles, another caller's targets.

**Readiness before runs.** Before a capability's batch becomes a run, the
planner asks once per pass whether the capability could run for the
organization at all. The first failing check is the reason:

| Reason | Check |
|---|---|
| `policy_disabled` | the capability's default tool is switched off for the organization; or the trigger refused for an organization policy (scan approval, a window that never opens, the managed scan paused) |
| `no_scope` | the organization has no active, unexpired scope entry and its unclassified-scans setting in force is `off` or unreadable (the gate would refuse every active target). With `low_impact` or `full` the capability is not paused: everything found is in scope unless excluded, and the gate decides each target (RFC-054 §16) |
| `tool_missing` | no sensor of the organization reports the tool |
| `tool_not_allowed` | sensors report the tool, but their grant or local policy does not allow it |
| `sensor_offline` | sensors with the tool exist and none takes work now |
| `sensor_outdated` | every online sensor with the tool reports a version below the catalog's minimum |
| `no_eligible_sensor` | no online sensor of the organization at all, or no zone that can place the run |
| `credentials_missing`, `quota_exhausted` | reserved (no capability declares a credential yet; coverage runs need an organization sensor) |

When a capability is not ready: no run, no blocked run, no gate call. Its
pairs whose time has come are paused with the reason in one statement, and
a pair already paused for another readiness reason takes the new one (a
pair paused for the same reason is not written again). On the first pass
where the capability is ready, its paused pairs become due and run in that
pass. A refusal of the whole batch by the trigger that means the same thing
(a sensor went offline between the check and the trigger) pauses the
capability with the mapped reason and retries after 30 minutes; any other
refusal of the whole batch (about its targets) blocks the batch's pairs
with the code. A start that fails for any other reason (a database error, a
run that failed while its tasks were written) backs the batch's pairs off as
`not_dispatched`: again after 1 h, doubled per failure, at most the cadence or a
day. It is not an attempt, so it uses none of the daily budget. When the database
itself is down, the back-off cannot be written either: the pairs stay due and the
next pass tries again, so only a partial failure costs the hour. When the scope
check cannot be read before a run exists, the pairs stay due and the next pass asks again.
Coverage triggers never record blocked runs. The checks read
only the organization's own catalog, sensors and scope entries; a reason
never names another organization's sensor. Readiness only narrows: a ready
capability still passes every trigger and claim-time check.

**Due times are spread.** A covered pair is due again after its cadence
and a blocked pair after its 6 h recheck, each stretched by the pair's own
fixed jitter of 0 to 10 % (from md5 of the asset id and capability, the
same in Go and SQL), so pairs settled together drift apart and a restart
does not re-align them. A new pair, or one whose precondition holds again,
is due at once. A blocked or paused pair whose precondition stops holding
becomes `not_applicable` like any other.

**Batches fill a task.** A capability's due batch starts when it fills one
task of the capability's default tool (the stage's chunk size, 25 when the
tool takes no list), when it holds a pair never tried before (a new asset's
first check starts on the next pass), or when its oldest due pair has waited a
tenth of the cadence, at most 6 h (2.4 h for daily DNS, 6 h for HTTP, ports and
templates). Until then the pairs stay `due` and the batch collects the
pairs that fall due meanwhile. The jitter spreads re-due times over a tenth
of the cadence, so pairs settled together come due inside that window and
one run carries them, instead of one small run per coalescing window. New
assets do not start a run each: a capability has one active run at a time, so
what arrives meanwhile shares the next run, within the daily budget. A pair the
gate refused before it ever ran waits for a batch like any other. The 1 h
coalescing window stays: once a batch starts it also takes pairs due
within the hour. The wait only delays coverage work: excluding an asset
still stops it at the claim-time check, and a scan a person starts is not
batched. When the daily budget leaves fewer pairs than a task, a batch of
that size is full.

**Port depth.** The platform names the port set of every port scan: a
coverage run of `scan.ports` (every 7 days per address, and at once for a
new address or name) scans the top 1 000 ports
(`stage.DefaultTopPorts`, `top_ports: 1000` in the job), never the
sensor's own default of the top 100. The same default fills a workflow
step or a scan of a port scan tool that names no ports (`ports` or
`top_n`); a set list, `top-100` or `full` is kept. The whole range runs
only when a scan sets it. The scope clamps still apply at claim: a job on
names whose addresses are not in scope is cut to the web ports, one on
unclassified assets to the low-impact list (`scope.LowImpactClamp`), and
a port-limited program target refuses any top list. A top-1 000 scan
removes an open port that the same source found with a shorter top list
or with the old default (`ports:top-100`, `ports:default`), so a port
that closed leaves the asset after the switch. Separate cadences per port
depth (re-checking only the known open ports daily, the whole range on a
slower cadence) need a depth column on the ledger and are not built yet.

**Passive capabilities and zones.** A passive capability (`resolve.dns`,
`lookup.rdap`, `lookup.asn`, `discover.subdomains`) sends no traffic to
its target. For an organization with scan zones, its public names skip
zone routing in the gate and at the trigger. A public name is registrable
under an ICANN public suffix, and none of the addresses it resolves to from
the platform is private or denied. So a public name that stopped resolving
is no longer refused `unresolved` or `zone_none`; its DNS re-check runs.
Internal names (a private answer, a non-public suffix, a special-use name such as home.arpa, local, localhost, internal, test, invalid, onion or example) and addresses keep
zone routing. One run carries either public names or routed targets: the
group of the batch's oldest target runs, and the other group stays due for
the next batch. Only the coverage run's own trigger can skip zone routing
(an unexported context marker), and every other gate check still applies.
Without zones, or for an active capability, nothing changes.

The two rules that look for subdomains read the entry's stored `discovery`
switch (`PUT /api/v1/scope/targets/{id}`; the console has no control for
it). It is on for every entry added without saying otherwise, with or without
an end date, and off for entries that had an end date when the switch was
introduced. The certificate watch is stricter: it follows permanent entries
only.

**Subdomain enumeration (`enumerate.subdomains`).** A `domain` asset gets
`enumerate.subdomains` every 7 days, next to the daily passive
`discover.subdomains`. It is an active stage (T1): every candidate is a DNS
query for `<label>.<root>`, so the rule, like the passive one, requires a
scope entry with discovery switched on, the run goes
through the full dispatch gate (exclusions, the system act scope, the
active-scan ceiling and attribution) and the claim-time re-check, and it is
not on the low-impact list (an unclassified asset never gets it). Its tool
is `dnsx-enum`, one root per task. The coverage run sets the scanner method
`bruteforce` and runs at standard depth; the command payload asks for
`wordlists: [{slot: labels, purpose: dns-labels}]` (`stage.ToolWordlists`)
and carries `context.depth: standard`. When the job is signed,
`contentpin` pins the small platform pack (`wordlists-s`) and an inline list
of the labels learned from the organization's own names under that root
(for example `reports` and `uat` from `reports-uat.example.com`). The learned
list is read for the job's own tenant only and sealed into the signed job;
it is never stored.

The tool has no list of its own, so without a stable `wordlists-s` pack the
job would be refused at claim. The API installs its built-in `wordlists-s`
and `wordlists-m` on start when no stable pack of that name exists
([wordlists.md](wordlists.md)), so this happens only when an administrator
revoked it and imported none. Coverage readiness checks this first: while
the platform has no such pack, the capability is paused with readiness
reason `content_missing` and its alert asks an instance administrator to
import the pack (see [wordlists.md](wordlists.md)). Coverage resumes on its
own once the pack is imported. An error reading the pack store does not
pause it; the claim-time pin still refuses the job.

**Deep onboarding of new roots.** The first enumeration of a new root runs
once at deep depth, then the root returns to the weekly standard pass.

- *A new root* is a `domain` asset whose `enumerate.subdomains` pair has
  never succeeded (no `last_success_at`). The pair exists only while an
  active scope entry with discovery on covers the root (the rule's `requires: [scope_entry]`),
  so this is a root added by a new scope entry, a root newly brought under
  one, or a root (an acquired domain) added to the inventory under an
  existing entry. Roots enumerated before this change keep the steady pass;
  roots never enumerated get the deep pass once.
- *Once* is recorded by the ledger itself: the pair settles `covered` (with
  `last_success_at`) when the deep run finishes, so a restart, a second API
  replica or a later pass never repeats it. No other table holds onboarding
  state. Deleting and re-adding the root creates a new pair, which is
  onboarded again.
- *Dispatch*: one coverage run has one depth, and one run per capability is
  active at a time. When a due batch of `enumerate.subdomains` holds roots
  still to onboard, the planner starts only those (at most 10 per run) at
  `depth: deep`; the other due roots stay due and go at standard depth in
  the next pass after the deep run finishes (new roots first). The deep job
  pins the medium pack (`wordlists-m`, up to 1,000,000 lines) plus the same
  learned labels and permutations as a standard job.
- *Failure*: a failed deep pass retries on the normal back-off, still deep.
  After 3 failures in a row (`fail_streak + platform_fail_streak`) the root
  falls back to standard, so a root is never left without enumeration; the
  first standard success completes onboarding. When the platform has no
  stable `wordlists-m` (revoked, none imported), the run starts at standard
  depth instead of being refused at claim.
- *Safety*: depth changes only the size of the label list. Which roots may
  be enumerated is decided exactly as for the steady pass (scope entry, the
  full dispatch gate, the claim-time re-check, domain proof on shared
  sensors); a refused root is blocked at every depth. The load on name
  servers is bounded by one deep run per tenant at a time, 10 roots per run,
  the sensor's rate limit and the medium pack's line cap. Onboarding state is
  the tenant's own ledger rows (`DueBatch` filters on the tenant).

**Dead names.** A name that does not resolve is an answer, not a failure.
A sensor reports it per target: in the result's `refused_targets` with
reason `unresolvable` and the DNS kind (`name_gone` for NXDOMAIN or NODATA,
`resolver_failed` when the lookup failed), or as a `name_gone` /
`resolver_failed` outcome. The list is read only for the task's own
targets, and a target it lists is never covered by the task.

- For `resolve.dns`, no answer settles the pair as `covered` with outcome
  `no_answer`. The name is then parked: the `resolves` precondition of every
  other capability fails for the asset, even when an older `resolves_to`
  edge or stored address is still there, so its active pairs turn
  `not_applicable` (reason `resolves`) and are never dispatched. Reconcile
  runs again in the same pass when a settlement parked a name, so no active
  run starts on it in between.
- A parked name is rechecked at 1 day, 3 days, 7 days and then weekly
  (consecutive no-answer results, jittered), never stopped for good. A
  covered `no_answer` pair is never a gap and never counts as failing.
- The first resolution that answers un-parks the name: reconcile makes its
  active pairs due, and they go through the full scope gate and the
  claim-time check like any new target. A name re-registered by a third
  party and pointing at a denied address is refused there.
- Any other capability whose target the sensor could not resolve is
  `blocked` with reason `unresolvable` (or `resolver_failed`) on the same
  1 d / 3 d / 7 d / weekly schedule. It is not a failure, so it raises no
  failure streak and no gap. A failed lookup of `resolve.dns` itself is
  blocked as `resolver_failed` in the same way: the resolver may be the
  sensor's own, so it does not park the name.

A sensor that reports every name of its task as dead can only park those
names: the assets and their pairs stay, the recheck is bounded, and a
resolution that answers brings them back.

**HTTP probe on names.** A root domain (`domain`) gets the port scan and
the web probe on the same conditions, pacing and gates as a subdomain, so
a site served on the apex name is checked too: one more target per root.
A name (subdomain or root domain) is probed only when it resolves and
is worth a probe (`web_port_or_unscanned`): an address it resolves to has
an active open port that may carry a web service (the web port set, the
alternate web ports such as 2083, 7443, 10443, any port 8000-8999, or any
port whose detected service is http, https or ssl), a web origin of the name
(`https://<name>` or `http://<name>`) was seen, or its ports are still
unknown (no port scan of the name or its addresses has succeeded and none
of its addresses has an open port on record). A name whose port scan found
no such port (for example only 22 or 3306) is `not_applicable` until one
appears; reconcile then makes it due again. The ports are then probed with
the name by the named-ports rule below (`coverage.WebAltPorts`,
`coverage.IsWebPlausiblePort`).

**Named ports in an HTTP probe batch.** The probe of a bare name tries the
scheme's default ports only, and a probe of `<address>:<port>` misses a
virtual host, CDN or load balancer that routes by name (TLS SNI, the Host
header). So a coverage batch of `probe.http` also probes `<name>:<port>`
for each other open TCP port (not 80 or 443) of the live addresses each kept
name resolves to (`resolves_to`, then `exposes`; a tenant-scoped lookup,
`AttributionRepository.OpenPortsOfNames`), at most 20 per name and the batch
cap in all (`scan/coverage_named_ports.go`). Only names the batch already
kept are used. Each `<name>:<port>` goes through the same gate call as the
batch (exclusions in host:port form, name ownership, scope entries and tier,
zones) and only the allowed ones run; they carry no coverage pair of their
own. A failed lookup or a refusal of the derived set as a whole leaves the
batch as it was. Workflows apply the same rule after a port scan
([scan stages](./scan-stages.md), "Open ports by name").

**Template scans on web services.** A web service reached by an IPv4
address (`https://203.0.113.10:8443`) is `not_applicable` for
`vuln.templates` with reason `no_named_twin` when an active web service
reached by a host name serves the same address on the same port (its
probe's `ip_addresses` and `port`): a named virtual host or a CDN-fronted
application answers its bare address with a default page, so the checks
run once, on the named service, with the right Host and SNI. An address
service with no named twin is still scanned. Reconcile makes it due again
when the named service goes away.

An open port is addressed as `host:port`; names and origins by name.
With the loop on, automatic enrichment of new assets is off: the loop
resolves and looks up every asset its policy names.

**Runs no sensor takes (`not_claimed`).** The readiness check sees
whether a sensor *could* take a capability's work; it cannot see every
reason the claim or a sensor's dispatch gate (grant, local policy,
intensity) keeps it. A coverage run whose step ends `NO_SENSOR` (no sensor
took its work before the run's deadline), or that reached its deadline
(`timeout`) with every command refused by the sensors that took it (local
policy, egress) or never picked up (`runNothingClaimedSQL`), counts on the
capability's hold (`asset_coverage_holds`, one row per tenant and
capability); a run that failed on its own stays a failure for the failure
rules (such as the deep onboarding fallback). Any other finished run resets
the count, a stalled one leaves it. At 3 runs in a row
the capability is paused with readiness reason `not_claimed`: its pairs
whose time has come, its failed pairs and pairs paused for another
readiness reason, until the probe time, and newly due pairs join the pause
on each pass. A live readiness reason still comes first. The pause lifts:

- when the tenant's sensor fleet changes: a hash of its organization
  sensors (state, tools, capabilities, local policy state, digest and kill
  switch, unzoned jobs), their grant versions, its zone assignments, its
  shared-fleet setting and the platform sensors' state and tools. It never
  reads heartbeats, health or load, so it moves on an administrator's or a
  sensor report's change, not every minute. The hash is computed and
  compared on the server only;
- at the probe time: 2 h after the third unclaimed run, doubled for each
  further one, at most 48 h (`NotClaimedRetry`).

Either way exactly one run goes (the probe time moves on as it starts). If
no sensor takes it either, the capability pauses again with the longer
wait; a run a sensor takes resets the hold. A fingerprint that cannot be
read is recorded empty: the pause then holds until the probe. The pause
raises the usual `readiness` alert ("Coverage paused: resolve.dns ... no
sensor took its last runs") with a link to the sensors, and the asset's
coverage shows the pair paused with that reason.

### Run by hand (discovery management)

Attack surface > Discovery groups the planned capabilities into four stages
and can run one stage, all of them, or cancel every active coverage run of the
organization. Run only moves the due time of the stage's covered, due and
failed pairs back by the batch wait; the next pass plans them as any due pair
(readiness, holds, budget, batch size, dispatch gate). Abort all cancels the
runs through the run cancel and the next pass settles them. Details and gates:
[EASM, section 4o](easm.md#4o-discovery-management-built).

## Info pass

Continuous coverage runs `vuln.templates` in two passes so no template runs
twice and the cost of info templates (many, and slow) can be tuned on its own:

- the **regular pass**, ledger key `vuln.templates`, severity low to critical
  (explicit in the scan's config), on the registry cadence (7 days);
- the **info pass**, ledger key `vuln.templates_info`, the same stage at
  severity `info` only. The key has its own row per web service, so its
  state, last success, failures and coverage gaps never mix with the regular
  pass; the asset page lists it as its own capability.

The info pass is due on the asset's first coverage (a new row is due at
once), after the organization's interval from its last success (default 30
days, 7 to 90), and early when the asset's technologies changed
(`asset_change_events`, attribute `technologies`) or a web endpoint of the
asset appeared or returned (`web_endpoint_events`) since the last success.
The change signals are the ones the change timeline already records; there
is no new detector. A change brings the pass forward at most once per 7 days.

Setting (scope settings, console Scoping > Settings, "Info checks"):
`info_coverage` (default on) and `info_coverage_days` (7 to 90, default 30).
Off parks the organization's info rows as `not_applicable` with reason
`info_pass_off` (never a gap, never planned); on revives them on their
cadence. A shorter interval pulls covered rows forward; a longer one applies
from the next settlement. No migration: the ledger key is a capability like
any other and the setting lives in the tenant's scope settings.

Everything else is unchanged: the info pass goes through the same dispatch
gate (scope entries, exclusions, tier, politeness, approvals), the same
batch and daily budget, the same readiness checks and the same claim path
as any coverage run. It has its own managed scan (one active run per
capability), so it never blocks the regular pass or discovery. Info matches
are filed as info exposures, not findings (exposure-taxonomy.md). Isolation:
the setting, the rows and both change queries are read per tenant.

## Screenshots

`http_service` carries the rule `capture.screenshot` every 30 days, only when
no named service serves the same address and port (`no_named_twin`, as for
`vuln.templates`). The tool is the sensor's `webshot`
([RFC-081](../rfcs/RFC-081-web-evidence-screenshots.md)).

- **Organization switch.** Readiness checks `web_screenshots_enabled` of the
  organization's attack surface settings before any run. While it is off, or
  the setting cannot be read, the capability is paused with reason
  `feature_off` ("screenshots are off for this organization"; the alert asks
  an administrator to turn it on): no run, no job, no picture taken. Only the
  tenant's own setting is read, so one organization's switch never plans
  another's pairs. Turning it on makes the paused pairs due on the next pass.
- **On change.** When ingest merges a probe into a stored `http_service` and
  its title, status code, redirect target or favicon hash changed, the asset's
  `capture.screenshot` pair moves to due now (`AssetCoverageRepository.PagesChanged`,
  tenant-scoped). A pair attempted in the last 24 hours stays as it is, so a
  page that flaps is captured at most once a day. A first value is not a
  change, and a pair that is paused, queued or not applicable keeps its state.

## Gap detection

After planning (tenants with automatic coverage on), at most every 15
minutes per tenant, the loop reads one health line per capability:
applicable pairs, gaps (no success for more than twice the cadence, not
counting pairs paused as unreachable), unreachable pairs, pairs
failing 3 or more times in a row, and pairs settled in the last 24 h with
and without the expected output. It raises:

| Kind | When |
|---|---|
| `gap` | any gap |
| `output_drop` | no expected output over at least 20 settled inputs in 24 h (a broken or blocked tool) |
| `failing` | a pair's last 3 or more observations of the target failed and its last outcome is one (never a platform-side failure; not for platform checks `dns.*`: a single asset's answer is shown on that asset) |
| `readiness` | pairs are paused for a readiness reason (the reason is part of the key) |
| `unreachable` | pairs are paused because their target did not answer from the organization's sensors (counts and the capability only, never the targets) |

Alerts are sent **on change**, never on a timer. Each key (capability,
kind, reason) has a row in `asset_coverage_alerts` (tenant-scoped), so a
tenant has at most one open alert per key. It goes out when its condition
appears, and again only when it gets clearly worse: the count at least
doubles and grows by 5 or more since it was last sent, at most once a day.
An improvement updates the open row silently, and the row is resolved
(cleared) when the condition goes away. A condition that clears and comes
back within three days comes back silently, so a failing streak or gap on a
few assets that flaps from run to run stays one alert. Several changes in one pass go out as one digest, at
most one digest per tenant per day; changes held by that limit stay
pending and go out with the next digest. Each message names the action and
links to where it is taken: the scope page for `no_scope`, the sensors page
for a sensor reason, Settings > Scanning > Tools for a tool or policy
reason, the assets for gaps. The message goes to the tenant's active
administrators in-app (`coverage_gap`) and to its integrations (event
`coverage_gap`, default-on for new integrations, not severity-filtered).
It carries counts and capability names only, never a host name. The state
is written before the message is sent, so restarts and replicas do not
repeat it, and a send that fails is logged, not retried every pass. The
operator sees fleet-wide aggregates with no tenant label:
`openctem_asset_coverage_gap_pairs{capability}` and
`openctem_asset_coverage_alerts_total{kind,capability}`.

**Platform-side failures** reach the operator, never the organization's
`failing` alert: every settled one is counted in
`openctem_asset_coverage_platform_failures_total{capability,outcome}`, and
at most every 15 minutes the loop reads the fleet-wide count of pairs with 3
or more platform-side failures in a row
(`openctem_asset_coverage_platform_failing_pairs{capability,outcome}`; an
outcome outside the known list is labelled `other`). A capability whose
count appears, or gets clearly worse by the same rule as the organization
alerts (doubles and grows by 5, at most once a day), goes to the platform
administrators' alert channel (e-mail to active platform administrators and
the console's alert webhook) with a warning log line
(`coverage keeps failing on the platform or sensor side`,
`alert=coverage_platform_failures`). "Platform side" means the check did
not run: every check runs on a sensor, never on the platform itself. The
usual cause of the `failed` outcome is a run no sensor picked up; its error
names why (for example a sensor that stopped taking new work because its disk
is low, [placement](placement.md)). The message carries the capability,
counts per outcome and the number of organizations, never a tenant, asset
or target. This aggregate is the one read across organizations, on purpose
and counts only; the state is held by the loop's single replica.

## Readers

- Asset liveness ([asset-liveness.md](asset-liveness.md)): every settled run hands its per-target verdicts (with the
  task's zone or sensor) to the liveness recorder: answered, no answer, resolved, NXDOMAIN or resolver failed. It never
  changes the ledger and never fails a settlement.

## Other writers

- DNS checks (`internal/app/easmdns`): rows `dns.dangling` and `dns.email`.
- Connector rotation (`internal/app/scancoverage`): rows `network_va.connector`.
