# Branch-only findings

A CI run or a repository scan on a feature or merge-request branch writes its
findings into `findings`, like any other scan. A finding that exists only on
such a branch is not exposure yet: the code has not reached the default or a
release branch. Counting it would inflate dashboards, start SLA clocks and
send notifications for code that may never merge. Such a finding is
**branch-only**: it stays visible where branch work is reviewed (the CI gate,
the run, the branch pages, a filtered findings list) and is left out of the
exposure views.

Migration `001138_finding_branch_only`. RFC-051 §5 (CI uploads).

## Which branches count

`branch_counts_as_exposure(branch_id)` (SQL, the one rule) is true when the
branch is

- the repository's default branch (`is_default`), or
- protected (`is_protected`, read from the code host by repository import,
  signed in the token of a GitLab run (above), or set by an administrator), or
- in a repository with **no known default branch yet**: nothing is hidden
  until the platform knows which branch is the baseline.

The scopes CI records requests, fork events and tags on (`pull/<n>`,
`merge-requests/<n>`, `merge-requests/source/<branch>`, `fork/...`,
`tag:<name>`) never count, known default or not: none of them can be the
default branch. A finding only they show counts once a branch of the
repository shows it.

A branch that no longer exists counts (fail open: a finding is never hidden by
a missing row). Feature, hotfix, develop and other branches do not count.

## Which branch is the default

A repository has one default branch. Every reader of "the" default branch (the
CI gate and its baseline, reopening, the package list, code scanning, the
branch API) takes the same one (`defaultBranchIDSQL`). When more than one row
is marked, the order is: a mark whose source is known, then a branch that was
reported on, then the oldest.

Who may name it, strongest first:

1. a person (`admin`): never changed by a run;
2. the code host (`connection`, `provider`): replaces everything below;
3. a scan report or CI run of the default branch (`inferred`), stored once;
4. the CI trust configuration's default branch: used to judge a run while
   none of the above is stored. It covers many repositories and says `main`
   when left empty, so it is not stored on a repository by itself.

A repository row also says `main` when nobody named a default branch. That
alone is **not** a default branch: a branch `main` marked default without a
source, never reported on, in a repository without a clone address counts as
"not known". The next verified CI run takes such a mark off
(`ClearAssumedDefault`, under the repository's default branch lock): the
branch row stays, no finding is changed, and the change is in the audit log
(`branch.set_default`) and in the repository's history. If two marked branches
were both reported on, the run changes nothing: the order above decides until
a person sets one.

**A default branch renamed at the code host** moves the mark in one write: the
new branch gets it, the old one loses it, the rows and the findings of both
stay, and the change is in the audit log and in the repository's history. The
next run on the new default reopens what stayed closed and lists what was left
out. The platform learns it from

- the GitLab connection, at a run. The answer is kept for an hour; a push on
  another branch that GitLab signed as protected asks again, at most once a
  minute;
- the repository sync, also when the branches cannot be listed;
- adding a repository from the code host, and the sync of one or many
  repositories;
- the signed GitHub webhook of the integration (`push` and `repository`
  events; each names the default branch), for the repository on the host of
  that integration only.

A name sent with a repository request (`POST /assets/repository`,
`PUT /assets/{id}/repository`) is used the same way
(`AssetService.useGivenDefault`): the caller's own choice (`admin`), or the
code host's (`provider`) when the request says so with
`default_branch_source: "code_host"`. The field only makes a name weaker; any
other value is refused. Adding a repository that exists is no edit: a default
a person chose stays, and the answer names the one in use.

A default a person chose stays. What the code host names is kept beside it
(`asset_repositories.host_default_branch`), and the repository page asks: "The
code host says trunk is the default branch. Here it is main." When the code host
names the branch that is already marked, but by nobody or only by a report, the
mark becomes the code host's; no default changed, so there is no entry in the
log or the history.

A default branch that was never scanned is no comparison: the verdict and the
page say so and name the branch that was scanned last, with the date. Only what
a scan leaves counts as one (a CI run of the branch with a report, a finding
seen there, a recorded scan), not the last commit an import or a webhook stores
(`branchScannedSQL`). One click makes the named branch the default (needs write
access to assets); nothing changes by itself.

The author of a commit is personal data. No signed CI token and no runner
report carries it, and the push events of the code host are not read for it, so
the page shows the commit and when it was reported, and no name.

Without any of these nobody tells the platform. A GitLab token still signs that
the pushed branch is protected (`ref_protected`), and the new default usually
is: the branch is then marked protected with the source `claim`
(`repository_branches.protected_source`, migration
`repository_branch_protected_source`). What comes back there reopens and what
is new there is listed. Such a mark

- never moves the default branch and is never put on it;
- is no baseline of the CI gate, so no verdict changes;
- closes no finding: a scan of the branch only marks its own copies fixed,
  and the next scan of the default branch closes the finding;
- never replaces what a person said, and a later token of the same branch
  takes off only a mark a token gave. It also goes when the branch stops
  being the default.

GitHub tokens sign nothing of the kind: without the webhook or the sync, a
person sets the default branch.

**Closing needs exactly one default branch.** While it is not known, or more
than one is marked, no scan closes a finding of the repository, on any branch;
a finding that comes back still opens. The CI verdict says so (`closing_off`,
informational; not on a request, a fork or a tag, which never close anything)
with what to do, and the log names the run. A full scan also
closes only findings whose own branch is the one it scanned, and none that
another counting branch has open. A finding whose own branch is gone follows
the default branch when a scan of it reports the finding; one never reported
there stays open, because no scan of the default branch proves it fixed.

What happens while the default branch is **not known**:

| Reader | Behaviour |
|---|---|
| CI gate | the trust configuration's branch is the comparison. Without a scan of it every finding counts as new, and the verdict says so with the reason `no_baseline` and what to do |
| Closing | nothing closes; the verdict says so |
| Reopening | a finding a scan closed as fixed that any branch reports again reopens. A request, a fork and a tag are never the default branch and reopen nothing |
| Lists and counts | findings of every branch count (above); one that was left out while another branch was marked default counts from the next report of it |
| Packages | packages are added to the repository's list, none is removed |

## The mark

A branch type guessed from the name (`main`, `release/*`) is a display label
and never counts (migration `002147`): anyone who can push can create
`release/x`. The CI gate uses the same rule for a pull request's baseline
(`ci-runner-identity.md`).

`findings.branch_only` (boolean, default false, partial index on
`(tenant_id) WHERE branch_only`).

| Event | Effect | Where |
|---|---|---|
| A finding is inserted with a branch that does not count | `branch_only = true` | `BEFORE INSERT` trigger `trg_findings_mark_branch_only` |
| A finding is inserted with no branch (host, cloud, pentest, manual…) or on a counting branch | `branch_only = false` | same trigger |
| A counting branch sees a branch-only finding (its occurrence there is recorded at ingest) | promoted: `branch_only = false`, the SLA deadline keeps its length measured from now, `sla_status = on_track`; its workflows (notifications, ticket rules) run as for a new finding | `promote_branch_only_findings()` from `FindingProcessor.promoteBranchOnly` |
| A branch starts to count (made default or protected) | its branch-only findings are promoted (no workflows) | `AFTER UPDATE` trigger on `repository_branches` |
| No branch still shows a branch-only finding | stale (`observation_state`; the status stays) | `ExpireFeatureBranchFindings` (finding lifecycle job) |

Only the insert sets the mark: a finding that already counts is never hidden
later, and a branch that stops counting hides nothing. `first_detected_at`
keeps the first sighting on any branch: the CI gate decides "new" on the
default branch from it, so a finding the merge request's gate already judged
is not new again after the merge. Each branch's own first and last sighting
stay in `finding_branch_occurrences`.

**Expiry.** An open branch-only finding (`new`, `open`, `confirmed`) expires
when the finding itself was not seen for the lifecycle job's default expiry
period and none of its occurrences is open and seen within its branch's
retention (`retention_days`, else the default). A deleted branch removes its
occurrences; a merged branch is no longer scanned, so its occurrences age out.
`keep_when_inactive` is not consulted: it keeps findings of branches that
count. Stale is never a fix (decision O2); a sighting makes the finding
present again without a regression flag.

## Where branch-only findings are left out

| Surface | How |
|---|---|
| Findings list, stats, groups, export, related CVEs (`GET /findings…`) | `vulnerability.WithFindingDefaults` adds `branch_only = false` unless the request filters on `branch_only`, a branch (`branch_id`, `open_on_branch_id`, `fixed_on_branch_id`), a scan (`scan_id`) or ids (`id`). `branch_only=true` lists them. |
| SLA warning and breach escalation | `AND NOT f.branch_only` in both controller queries |
| Notifications and ticket rules on new findings | the created callback skips them (`FindingProcessor.withoutBranchOnly`); a promoted finding runs it then |
| Regression follow-up (fresh SLA, ticket comment, notification) | skipped for branch-only findings |
| Dashboards (stats, trend, MTTR, velocity, recent activity, data quality, process metrics), the executive summary and its top risks | `NOT branch_only` in `dashboard_repository.go` |
| Program metrics, CTEM cycle metrics, validation coverage by priority, findings by source | `NOT branch_only` in each query |
| Daily risk snapshots | `NOT branch_only` in `risk_snapshot.go` |
| Asset finding counts (inventory, `has_findings`, aggregate stats, graph), asset group and business unit counts, group findings | `NOT branch_only` in the asset, asset group and business unit repositories |
| Threat model status (findings on the model's assets) | `ListThreatFindings` |
| Attack paths: which assets are targets, and the finding that enables a step (not the finding counts on a node) | `KEVCriticalCountsByAsset`, `PentestCountsByAsset`, `AttackPathFindings` |
| Remediation suggestions, and the auto-join of new findings into a fix | `RemediationSuggestionRepository.Candidates` |
| Remediation groups: list, bulk resolve, campaign progress by fix | `NOT branch_only` in `FindingRemediationKeyRepository` |
| Emerging-threat alerts: which organizations an event plans, the affected assets, the baseline, the auto-join into a response task | `NOT branch_only` in `ThreatAlertRepository` and `ThreatAlertResponseRepository`; a promoted finding queues its CVE for planning (migration `promoted_finding_queues_threat_alert`) |

A finding a person already put in a remediation task stays there: only the
automatic paths skip branch-only findings.

Unchanged on purpose: the CI gate and the run page (they read the run's own
fingerprints; the gate's findings link adds `branch_only=true` for a run on a
branch that does not count, so it opens the branch's own findings), the branch pages and per-branch counts, a finding opened by
id, and the secret-to-credential bridge (a secret pushed to any branch of a
hosted repository is already exposed).

## Provenance in the finding detail

`GET /api/v1/findings/{id}` returns `provenance`:

- `branches`: every branch the finding was seen on (`finding_branch_occurrences`
  joined to `repository_branches`), the default branch first, then the
  protected ones: first and last commit, first and last time, the branch
  status (`open`, `auto_fixed`, `resolved`), when it was fixed there
  (`resolved_at`) and whether the branch is protected (`is_protected`). At
  most 20.
- `runs` and `first_run`: the CI runs that reported it (`ci_runs` joined
  through `ci_run_findings` on the finding's fingerprint), newest five and the
  first one, with the pipeline URL (http(s) only), external run id, branch,
  commit and merge request. Only for a caller holding `scans:ci:read`; the
  run's actor and token data are never part of it.

`findings.last_seen_branch` / `last_seen_commit` follow the latest sighting:
`Finding.EnrichFrom` moves them with the scan id, and the batch enrich
update writes them (before, a re-sighting kept the first sighting's branch
and commit forever). The drawer reads "last seen" from the newest branch
occurrence.

## Fixed on the default branch, still on a protected branch

A protected branch (`is_protected`, from the code host or an administrator)
is a release line that ships: a finding fixed on the default branch but still
present there is still exposure. Branch names never count here: only
`is_default` or `is_protected` (`FindingRepository.BranchCountsAsExposure`),
not `branch_counts_as_exposure`, which also counts every branch of a
repository with no known default.

| Event | Effect | Where |
|---|---|---|
| A full default-branch run no longer reports a finding that is still `open` on another counting branch | the finding stays open (not a candidate, not proposed); the run counts it as `kept_open_on_branch` (metric, log, audit metadata) | `RepoCoverageStaleFindings`, re-checked in the `ResolveRepoCoverageStale` UPDATE |
| A full default-branch run of one tool no longer reports a finding another tool still sees | the finding stays open; the tool's record says since when it no longer sees it | [finding closure](finding-closure.md), "A finding several tools report" |
| A whole-repository scan of a protected branch no longer reports it | that branch's occurrence becomes `auto_fixed` | `AutoFixStaleBranchOccurrences` |
| ... and the scan is a clean command-bound protocol v2 run or a judged CI run that qualifies (below), the default branch's occurrence is `auto_fixed` and no counting branch has it open | the canonical finding resolves (`auto_resolved`, reason `fixed_on_every_protected_branch`, same status, source, secret and re-key guards as the default-branch close); the organization's closing mode still decides, and a finding it would propose stays open until the next default-branch evaluation | `ResolveFixedOnEveryCountingBranch` from `Service.sweepBranchOccurrences` and `Service.EvaluateCIRunCoverage` |
| The release fix lands first | the next default-branch close finds no open counting occurrence and resolves | `ResolveRepoCoverageStale` |
| A protected branch sights a finding a scan closed as fixed (`resolution = auto_fixed`, `verification = covered_scan`) | reopened as a regression | `withoutDefaultBranchResolved` + `CountingBranchFixedFingerprints` |
| A protected branch sights a finding a person closed, or a feature branch sights anything the default branch resolved | withheld (`reopens_withheld`) | same |

A feature branch never keeps a finding open and never reopens one. A
finding seen only on a protected branch (never on the default branch) is
not closed automatically: its per-branch row shows the branch state, and a
person closes it with a reason.

Marking a branch fixed needs the same proof as the default-branch close: a
command-bound run that completed by itself, or a judged CI run that
qualifies. An unbound report (warn mode) marks nothing fixed, whatever
coverage it claims, and a CI upload marks nothing until its run is judged.

### Which run is newer

The newest commit's scan decides. The order of runs is the pipeline number the
code host signed in the token (`ci_runs.external_run_id`), compared only within one
code host, repository and branch. The number is given when the pipeline
starts; a job or a pipeline run again keeps it. The runner's clock never
decides, and neither does who uploads last
(`internal/infra/postgres/ci_run_order.go`).

A run is **older** when a pipeline with a higher number, for another commit,
reported on the same branch before it. The same commit scanned again is never
older.

| The run is | adds findings | reopens | closes | last commit, package list |
|---|---|---|---|---|
| the newest, or of the same commit | yes | yes | yes, with the proof below | sets them |
| older | yes | no, once a newer run scanned completely with the same tool and no longer reported it | nothing a newer run scanned with the same tool | adds packages, removes none; the last commit stays |
| not comparable (a provider without growing numbers, a request, a fork, a tag) | yes | by time | as before | as before |

- A finding closed by a CI run reopens when the run that reports it follows
  the one that closed it, whatever time the report carries; also when the
  closing run scanned another branch, which says nothing about this one.
- A finding closed by a person or by another source reopens by time: the
  report's, never earlier than the start of its CI run by the platform's clock.
- An older run that sees a closed finding leaves it closed and writes "Seen
  again in an older commit. Not reopened." in its timeline, once per run.
- A finding only an older run reports is stored open; the next run of the
  branch closes it when it is gone.
- A quick job of another tool on a newer commit makes no scan older: the tools
  and what they scanned are compared.
- The part of the repository a run covered is not compared. A finding an older
  run reports also stays closed when the newer run of the same tool scanned
  another part (another path, or jobs that split the work); the next run that
  reports it reopens it.

GitHub and GitLab numbers grow. The numbers of the other providers are not
compared.

### CI runs that close findings

When a CI run's first verdict is stored (`cirun.Service.closeCoveredFindings`)
it closes what it proved fixed, only when all of these hold:

- the run is OIDC-verified (it exchanged a token a trust configuration
  admitted) and belongs to a pipeline;
- it is a push, not a pull or merge request and not a fork, on a branch the
  repository stores as its default or as protected;
- every report it applied claimed explicitly full coverage and dropped no
  item (`ci_runs.coverage_gaps` counts the reports that did not; any gap
  stops the run, migration `20261202045211_ci_runs_coverage_gaps`), every
  upload was applied, no scanner or capability failed and every sighting was
  recorded (not over the run's findings cap).

When a condition fails, the reason is stored on the run
(`ci_runs.close_refusal`, migration `20261231130000_ci_run_close_refusal`),
returned as `close_refusal` by `GET /api/v1/ci/runs` and `/ci/runs/{id}` to
whoever may read the run, and shown with the next step in the run detail and
on the repository's CI/CD card (the card leaves `not_a_push` out). It is one
of the codes below, never free text, so it says nothing about another
repository or organization. A run judged before the column existed has none.

| Code | The run closes nothing because |
|---|---|
| `not_verified` | it did not exchange a token a trust configuration admitted |
| `not_a_push` | it is a pull or merge request, a fork, or names no branch |
| `no_pipeline` | it belongs to no pipeline |
| `branch_not_counting` | its branch is neither the default nor protected |
| `scan_failures` | a scanner or capability failed |
| `uploads_not_applied` | an accepted upload was not applied |
| `findings_over_cap` | it reported more findings than a run records |
| `no_reports` | it has no applied report or names no tool |
| `coverage_gap` | a report was not explicitly full, or dropped an item |
| `lookup_failed` | the platform could not read what it needs to decide |
| `no_one_default_branch` | the repository has no default branch or several |

The reason covers the run as a whole. A run that may close can still leave a
finding open for the per-finding rules below (another tool or workflow, changed
rules, the closing mode, the blinding guard); those are not in this field.

Then, per tool the run declared (`ingest.Service.EvaluateCIRunCoverage`),
and only for the finding sources that tool's reports covered in this run
(`ci_runs.tools[].sources`: the report's source and each finding's, from
`ingest.ReportFindingSources`). One tool can answer several capabilities
(trivy: dependencies, infrastructure code, images); a run of the iac job
proves nothing about the dependency findings the sca job reported in an
earlier run. A finding is of the tool when its tool name, put in the form
the run stores its tools in (lower case, only `a-z 0-9 . _ -`: "Semgrep OSS"
is `semgreposs`), equals the run's. A tool recorded without sources closes
nothing:

- the branch's open occurrences the run did not report become `auto_fixed`;
- on a protected branch, the findings no counting branch has open resolve as
  above;
- on the default branch, a finding closes when the run did not report it,
  its last sighting was an evaluated CI run of the same workflow (the CI
  scan profile) and nothing saw it after, the run
  ran the same rules (below), it passes
  the guards of the default-branch close and no counting branch has it open.
  The blinding guard (more than 100 findings and more than half of the
  tool's open findings) holds a mass close: nothing closes and every
  candidate goes to Ready to close for a person (`findings:verify`). The organization's
  closing mode decides per finding (`ci_default_branch`).

#### The same rules

A scan that no longer reports a finding proves it fixed only when it ran the
rules that found it. This holds for CI runs and for sensor scans of a
repository, on every branch (`internal/infra/postgres/finding_rules_changed.go`).
The run's tool block is compared with that of the finding's last sighting
(for CI the last push run that reported it, `ci_runs.tools`; for a sensor the
header of its report):

| Last sighting and this run | An unreported finding |
|---|---|
| Either one names `repository-rules` (rules read from the scanned repository) without a digest | stays open |
| Every content release (`tool.content`: name and SHA-256, or version) of the last sighting is among the run's | closes |
| A content release is missing or different, or only one of the two names its content | stays open |
| Neither names its content, same tool version (or none on both sides) | closes |
| Neither names its content, another tool version | stays open |
| The record of the last sighting is gone (retention: sensor reports after 30 days, the findings of a CI run after 90) | stays open |
| The last sighting's report carried no tool block, or this run carried none or left no stored report | closes |

A finding that stays open is marked no longer reported (`observation_state`
`stale`) and its timeline says why, once (`rules_changed` or
`rules_unknown`). When the new rules report it again and then stop, it closes
as usual. A finding that was fixed at the same time as the rules changed stays
open as "no longer reported" and has to be closed by hand; the findings
list finds them with the filter Observation "Not seen recently"
(`observation: stale`). Dependency and container
image findings are left out: an advisory database finds them, not rules, and
it changes every day. The databases `trivy-db` and `trivy-java-db` in
`tool.content` are not compared.

For CI the last sighting is looked for in the repository's 20 newest push runs
and only then in the whole history. With 10,000 findings missing from one run
and 200 runs of history the statements take 0.5 to 0.7 s; when none of them is
in the newest 20 of 500 runs, about 10 s. A statement stopped at the database
role's limit (60 s by default) closes nothing: the upload is stored and the
next run tries again.

#### Several jobs with the same tool

Jobs of one pipeline can run the same tool over different parts: two rule sets,
two folders. A pipeline is the runs of one code host, repository, workflow,
branch, pipeline number and commit (`internal/infra/postgres/ci_pipeline_jobs.go`).

- What one run reports is in the commit: no other run of that pipeline closes
  it, in any attempt, and a run reopens what another run of its pipeline closed.
- A finding closes when no run of the pipeline reports it and as many clean
  runs of the tool with the same rules ended as in the pipeline that last
  reported it on the branch. Runs are counted within one attempt, the one with
  the most. The run that completes the number closes. A run that left something
  out is not counted.
- One clean shared run (`--aggregate`) is enough after a pipeline without one.
- Where more than one run is needed, a failed scan of the same kind, or one that
  names no kind, stops the closing for that pipeline.
- With fewer runs the finding stays open. From the second such pipeline it is
  marked no longer reported (`fewer_scans`), with one timeline line in 30 days.
- With one job per tool nothing is counted: the rules above decide alone.

The runs are counted, not told apart:

- After a pipeline in which somebody ran a finished job again by hand, a finding
  fixed right then stays open and marked until a person closes it or as many
  clean runs come. GitHub numbers its attempts, so running everything again
  does not count twice.
- A finding can close while the job that sees it has not ended, when another job
  was repeated, added or put in its place, or in the first pipeline after a
  change from a shared run to separate ones. The next report of that job
  reopens it.

One shared run for all jobs of a tool avoids both.

How a CI upload's `coverage_type` is trusted per branch is in
`shift-left-ci-scanning.md`.

The finding page shows one row per branch: open, fixed (with the date), or
"not scanned since <date>" when an open occurrence was last seen longer ago
than the organization's setting (Settings, Findings and assets, Branch
status: `stale_after_days`, 1 to 365, 30 by default; `GET/PUT
/api/v1/organization/settings/branch-state`, `settings:read` /
`settings:write` and the owner or administrator role, audited). The API computes each branch's `state` (`open`,
`fixed`, `not_scanned`) with that setting; it changes no status. Protected
branches are marked, and a summary reads "Fixed on main,
still on release/1.x". The findings filter
`fixed_on_default_open_on_protected=true` lists the findings fixed on the
default branch and still open on a protected branch (the backport list); it
is a constant predicate on `finding_branch_occurrences`, pinned to the
caller's tenant, inside the caller's data scope like every findings filter.

Performance (scratch database, 75 000 findings, 143 000 occurrences, one
tenant with 50 000): every new check is a lookup on `uq_finding_branch
(finding_id, branch_id)`. The close guard over 400 open findings of one
repository: 3 ms. The settle UPDATE for 146 findings: 40 ms. The filter's
count over the 50 000-finding tenant: 79 ms (parallel scan, like the other
occurrence filters); its first page of 50: 3 ms. A CI run's candidates for
one repository and tool (500 open findings, 142 000 CI sightings): 10 ms,
each check on `idx_ci_run_findings_tenant_fingerprint`; its branch sweep:
12 ms. No index was added.

## Security

- Every query that reads or changes the mark is tenant-scoped
  (`tenant_id = $1` on `findings` and on `finding_branch_occurrences`); the
  branch trigger promotes per tenant of the branch's occurrences. Tests prove
  another tenant's promotion, lookup and expiry change nothing.
- The default can only narrow a list: it adds a predicate to the caller's
  compiled filter, which keeps the tenant, data-scope and pentest-membership
  predicates.
- A report cannot hide its findings by claiming a branch: the CI run's branch
  comes from the verified token (RFC-051), the default branch is never moved
  by a report (`maybeSetDefaultBranch`), and a repository with no known
  default branch hides nothing.
- A failed branch-only lookup notifies (fail open toward today's behaviour).
- Across branches: a failed protection or scan-fixed lookup withholds the
  reopen (fail closed); the settle UPDATE re-checks branch protection, the
  branch's repository and every guard; a CI job on a branch that is not
  protected cannot claim a full scan.

## Tests

- `tests/integration/one_default_branch_test.go`,
  `internal/infra/postgres/default_branch_db_test.go`: one default branch for
  every reader, the repair by a run (also of crossing runs), a person's
  choice, and the table of a default branch that is not known.
- `internal/infra/postgres/finding_branch_only_db_test.go`: marking by branch
  kind, promotion (and its SLA restart) by a counting sighting and by branch
  reclassification, the default list, expiry with its activity, and the
  cross-tenant negatives.
- `internal/app/ingest/branch_only_test.go`: workflows skip branch-only
  findings and run for promoted ones.
- `pkg/domain/vulnerability/finding_branch_only_test.go`: the list default.
- `internal/infra/postgres/finding_counting_branches_db_test.go`: main fixed
  while release (protected) is open stays open with the right per-branch
  states; release fixed later resolves; a feature branch never blocks; the
  backport filter with out-of-scope and cross-tenant negatives.
- `internal/app/ingest/protected_branch_test.go`,
  `internal/app/ingest/processor_branch_reopen_test.go`: only a trusted run
  on a protected branch settles; the closing mode decides; a protected
  sighting reopens a scan-fixed finding, a feature-branch one does not.
- `tests/integration/ci_protected_branch_coverage_test.go`: a CI "full"
  claim on a branch that is not protected is partial; a partial or diff scan
  of a protected branch marks nothing fixed; a full one marks only that
  branch.
- `internal/infra/postgres/branch_only_metrics_db_test.go`: dashboards, the
  executive summary, recent activity, the threat model and asset counts leave
  a branch-only finding out, and count it once promoted.
