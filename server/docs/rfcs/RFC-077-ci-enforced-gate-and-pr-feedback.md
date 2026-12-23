# RFC-077: CI enforced gate, pull request feedback and diff-aware runs

| | |
|---|---|
| Status | Implemented in part (decisions G-1..G-10 adopted 2026-10-11; open items in section 8) |
| Related | RFC-051 (CI runner identity and the central gate), RFC-008 (superseded scanning path), RFC-040 (result binding), RFC-043 (finding identity), RFC-050 (asset access model) |

## 1. Summary

RFC-051 gives a CI job a short-lived identity and a central verdict. What
happens after the verdict is still up to the job: the job's exit code is the
only enforcement, and the only feedback is the job log, a job summary and,
when the customer opts in, SARIF in the code host's own code scanning. A
pull request author can turn the gate off by editing the pipeline file, and
nobody on the pull request sees which findings it introduced.

This RFC moves enforcement and feedback to the platform:

- the platform posts the verdict to the code host as a **commit check**
  that branch protection can require (the job cannot forge or skip it);
- the platform writes **one pull request comment** (new findings, upserted)
  and inline comments on changed lines, through an installed **SCM app**
  with short-lived, repository-scoped tokens;
- an **ungated merge** alert fires when a default-branch commit arrives that
  never had a passing verdict;
- the runner scans only what a pull request changed (**diff-aware runs**),
  and the gate compares with the pull request's **base branch**;
- policies get **per-capability and per-rule modes** (block, comment,
  monitor) and an optional repository file that can only tighten them.

```
CI job ── openctem-ci scan ──▶ POST /ci/runs/{id}/results ─┐
        └ openctem-ci gate ──▶ POST /ci/runs/{id}/evaluate ─┤ verdict stored
                                                            ▼
                                     decoration job (outbox) ──▶ SCM app installation token
                                                            ├─▶ check "OpenCTEM gate" on the commit
                                                            └─▶ PR comment + inline comments
```

## 2. Decisions

- **G-1** The verdict that protects a branch is the platform's check, not the
  job's exit code. Customers make the check **required**; the job's exit
  code stays for fast feedback and for code hosts without an app.
- **G-2** Decoration uses an **SCM app installation** (GitHub App; GitLab
  group access token or OAuth application where no app model exists).
  Tokens are minted per call, live at most one hour and cover only the
  installation's repositories. No personal access token is used: a GitLab
  token is accepted only when it acts as a bot user (a group or project
  access token). On GitLab any Developer of a project can also set a
  commit status of the same name, so the status is feedback, not an
  enforcement point; enforcement there is the pipeline itself
  (`workflow_refs` on the central template) and merge request approval
  rules that require the gate job.
- **G-3** Decoration runs **after** the verdict is stored, from the
  notification outbox, never in the evaluate request. A decoration failure
  never changes a verdict; it is retried and shown on the run.
- **G-4** **First verdict wins.** An evaluated run takes no second verdict;
  a re-run of the pipeline is a new run (RFC-051 already gives re-runs their
  own run).
- **G-5** Baseline for a pull request: its **base branch** when the platform
  has scanned it, else the repository's default branch, else no baseline
  (every finding is new, fail closed). The base branch is a job-reported
  hint; it can only choose among branches the platform scanned for the same
  repository, never widen what passes.
- **G-6** **Diff-aware runs** on pull requests by default; full runs on
  default-branch pushes and schedules. A diff run never marks findings not
  observed and never resolves (already true for the `ci_run` binding).
- **G-7** Policy modes per capability and per rule: `block` (fails the
  gate), `comment` (shown on the pull request, never fails), `monitor`
  (recorded only). A rule's mode wins over its capability's; anything unset
  blocks. A new secret always blocks, whatever the modes. Stored on the
  policy (`ci_gate_policies.modes`); the strictest of several business-unit
  policies keeps, per key, the stronger mode and drops a key one of them
  leaves unset (block).
- **G-8** A repository file `.openctem.yml` may only **tighten** the
  effective policy and may **request** exceptions (fingerprint or rule and
  path, reason, expiry). A requested exception becomes a pending suppression
  rule and applies only after approval through the existing suppression
  workflow. An organization can forbid the file.
  Implemented: the runner sends the file's gate part as `repo_policy` with
  `POST /ci/runs/{id}/evaluate`; values apply only when stricter (severity
  threshold, `new_findings_only: false`, `fail_on_kev: true`, a lower EPSS
  threshold, `block_rules`); an invalid file is refused (400); exceptions
  (`rule_id`, optional `path`, `reason`, `expires` within 90 days) become
  pending `accepted_risk` suppression rules on the repository, from non-fork
  default-branch runs of a verified commit only, once each; a policy with
  `allow_repo_policy: false` makes the platform ignore files (the verdict
  says `repo_file: ignored`).
- **G-9** Pre-existing committed secrets: a **new** secret always fails; a
  secret already open on the base branch fails default-branch runs and is a
  `comment` on pull requests, so one historic secret does not block every
  pull request.
- **G-10** Trust hardening: a trust configuration's owners are **pinned to
  their immutable ids** (repository owner id, namespace id) on first
  admission, and an optional `workflow_refs` rule admits only pipelines that
  run listed central workflows at listed refs.

## 3. Check and comments

### 3.1 Check

Name `OpenCTEM gate` (aggregate runs: one per pipeline run). Conclusion:
`success` (pass), `failure` (fail), `neutral` (warn mode with `would_fail`),
`action_required` when a scanner failed. Summary: counts (new, pre-existing,
accepted, blocking), policy source, baseline branch, break-glass notice, link
to the run. Up to 50 annotations for new blocking findings on changed lines.
The check is posted to the commit the run's verified claims name; a run
whose commit is not verified (RFC-051 P-4) gets no check.

### 3.2 Comments

One summary comment per pull request, found by a hidden marker and updated
in place: new findings by severity (title, rule, file and line, link), a
collapsed count of pre-existing findings, the verdict. Inline review
comments only for new findings in `block` or `comment` mode on lines the
pull request changed, at most 25 per run, marked with the finding
fingerprint so a later run does not repeat them and resolves them when the
finding is gone. Text is built from platform data and escaped; scanner
messages are truncated; secret values and previews never appear.

### 3.3 Installation and binding

`scm_app_installations` (tenant-scoped): provider, host, installation id,
account (organization) id and login, repositories selection, created by,
status. An installation is bound to a tenant by an administrator
(`integrations:write` or `scans:ci:write`, with step-up) whose identity on
the code host is an owner of the installing account (verified through the
code host during the install callback: an active admin membership of the
organization, matched by organization id, or the user account itself; the
user token is revoked after the check). The install state is single-use. A run is decorated only when its repository asset is
in the same tenant and the installation covers that repository. Two tenants
cannot bind the same installation.

## 4. Ungated merges

On a default-branch run, the platform looks up the pull request that
produced the head commit (through the installation, when present). A merged
pull request whose head commit has no passing verdict of a non-fork run
raises `ci.ungated_merge` (once per commit), with the pull request link.
On GitLab the group connection names the commit's merged merge requests, and a
passing verdict on the request's head commit counts as well, because most merge
request pipelines do not name their request. Without an installation or a
connection, or when the code host cannot say, the alert is not raised.

## 5. Diff-aware runs

`openctem-ci scan --diff auto` (default on pull request events) computes the
changed files from the merge base with the base branch the CI system names
(GitHub `GITHUB_BASE_REF`, GitLab `CI_MERGE_REQUEST_TARGET_BRANCH_NAME`,
Azure `SYSTEM_PULLREQUEST_TARGETBRANCH`, Bitbucket
`BITBUCKET_PR_DESTINATION_BRANCH`). SAST runs with a baseline commit,
secrets on the commit range, SCA on changed manifests and lock files (full
when a lock file changed). The run records `scan_mode` (`full`, `diff`) and
`base_ref`. A missing merge base falls back to a full run.

## 6. Data model

| Change | Migration |
|---|---|
| `ci_runs.base_ref`, `ci_runs.scan_mode`, `ci_runs.decoration_state` (pending, posted, failed, skipped) | additive columns with defaults |
| `ci_gate_policies.modes` JSONB (per capability and rule id) | additive, default `{}` |
| `scm_app_installations` (tenant-scoped, composite foreign keys) | new table |
| `ci_trust_owner_pins` (tenant, trust configuration, owner name, owner id, pinned at, pinned by run) | new table |

`SaveVerdict` updates only a run in `running` status (G-4). Verdict revisions
(section 9) add `ci_runs.policy_snapshot`, `verdict_revision`,
`verdict_revised_at`, `gate_job_id`, `gate_job_retried_revision`, the
append-only `ci_run_verdicts`, `tenants.ci_reopen_on_decision`,
`ci_reopen_pauses` and `ci_reopen_holds` (migration
`20261129064253_ci_run_verdict_revisions`, additive).

## 7. Security

| Threat | Control |
|---|---|
| A pull request disables or edits the scan job | Required platform check (G-1); `workflow_refs` rule (G-10); ungated-merge alert |
| A job re-evaluates to flip a stored failure | The job never changes a verdict (G-4 as amended in section 9): asking again returns the run's latest revision; only a platform re-judge after a final decision appends one |
| A decision (or a stolen account) opens merge requests in bulk | Re-judge only on final decisions, with the first verdict's policy snapshot and failures; circuit breaker holds a person's serious reopens past 20 per hour until an owner resumes them; owner notice on a serious reopen; audited; organization switch (section 9) |
| A job claims a wider baseline | The base branch is a hint among the repository's scanned branches; no baseline fails closed |
| Comment spam or injection | One upserted summary, capped inline comments, escaped platform text only |
| Cross-tenant decoration | Installation bound to one tenant by a verified owner; repository asset must be in that tenant; installation must cover the repository |
| Leaked app credential | App private key encrypted at rest; installation tokens at most one hour, narrowed to the one repository and to `checks: write`, `pull_requests: write`, `metadata: read`, cached per repository and permission set; every post audited (`ci_run.decorated`) |
| Replayed app webhook (a captured suspend or unsuspend) | HMAC over the body, then each `X-GitHub-Delivery` accepted once for 24 hours across replicas (fails closed when the store is down) |
| A fork event (`pull_request_target`, `workflow_run`, `issue_comment`) carries the base branch's ref and commit | Never a default-branch run: findings go to a `fork/...` branch that does not count as exposure, no check is posted on the base commit, no ungated-merge check |
| Repository file loosening policy | Tighten-only; exceptions are pending suppression requests that need approval |
| Name taken over on the code host | Repository name bound to repository id (RFC-051 section 8); owner pinned to owner id (G-10) |
| SSRF through a code host URL | Hosts from the installation or integration only, SSRF-guarded client |

## 8. Phases

| Phase | Content | State |
|---|---|---|
| A | First verdict wins; base-branch baseline; secrets on pull requests (G-4, G-5, G-9) | Implemented |
| B | Owner id pins and `workflow_refs` rule (G-10) | Implemented |
| C | SCM app installations, check, summary comment (G-1..G-3) | Implemented; inline review comments open |
| D | Ungated-merge alert | Implemented for GitHub and GitLab |
| E | Diff-aware runs in `openctem-ci` (G-6) | Implemented for sast; secrets and dependencies open |
| F | Policy modes and `.openctem.yml` (G-7, G-8) | Implemented |
| G | Verdict revisions and re-judge on decision (section 9) | P0.1 implemented (revisions, commit re-judge, hooks, circuit breaker, check re-run, settings); P0.2 open (check run per revision, GitLab gate-job retry, approval mode, merge request note) |

Code to cloud, first step (implemented): a CI `container` report carries the
image's content digest (`metadata.properties.image_digest`); the platform
suggests relationships from the run's repository to the tenant's assets whose
properties carry the same digest (`contains` for a container image asset,
`deployed_to` for a Kubernetes workload or cluster, or a host), confidence
0.8, for an administrator to approve in the relationship review. The digest
is the job's own report, so nothing is linked without review.

Not in this RFC: image assets of their own with findings filed on them, and
platform-run pull request scans (RFC-051 R4).

## 9. Amendment: verdict revisions and re-judging after a decision (2026-11-29)

A final decision in the platform (a finding marked false positive or
duplicate, a risk accepted with an end date, a suppression rule fully
approved) now reopens the merge requests the gate blocked, without a push
or a rescan. Design and threat model: `docs/architecture/ci-gate-rejudge.md`.

**G-4 amended.** The first verdict of a run is revision 1 and never changes.
The CI job cannot change a verdict: a job that asks again gets the run's
latest revision. Only the platform appends revisions:

- a re-judge after a final decision (cause `decision`), on the run's stored
  findings, with the decisions as they are now and everything else from the
  first verdict's snapshot (the policy as applied, the baseline comparison,
  the run's own failures). A policy change is not a decision: it applies to
  the next run. Infrastructure reasons are never cleared, and the judged
  findings' facts (severity, KEV, EPSS, fix) are frozen in the snapshot:
  only status, an accepted risk's end date and suppression are read now,
  and a revision needs at least one blocking finding with a final decision.
- a fresh attempt of a scan job (cause `evaluate`): a later attempt that
  joins an evaluated aggregate run and uploads opens it again and is judged
  with the decisions and policy of now. A later attempt that only asks for
  the verdict (a retried gate job) gets the latest revision.

Revisions are append-only (`ci_run_verdicts`, enforced by a trigger).

**Unit: the commit.** A decision re-judges every failing run on the head
commit of each affected pull or merge request, and the commit's check
(strictest of each pipeline's latest verdict) reopens only when none fails.
Only the commit of a pull request's latest run counts, only while the code
host reports the request open with that head; forks, unverified commits and
runs older than 14 days are never re-judged.

**Triggers.** The finding status path (status change, approvals, bulk
dismiss) for `false_positive`, `duplicate` and `accepted`; a suppression rule
once fully approved; a re-run of the OpenCTEM gate check on GitHub
(`check_run` `rerequested`, App webhook), which re-judges with the platform's
decisions and runs nothing in CI. Each queues a `ci_rejudge` durable job,
coalesced for 20 seconds per subject; the tenant is the job row's.

**Circuit breaker.** Serious reopens (a secret, a known-exploited or a
critical finding unblocked) are counted per person and pull request per
hour. Past 20 the person is paused and their reopens are held, never
dropped; while a commit has a hold no re-judge reopens it. Re-judges no
person asked for are counted under one no-person id. A person's reopens
and resumes are serialized by an advisory lock. Owners and
administrators are told; an owner resumes the person in the CI settings,
which releases the held reopens as re-judge jobs. Every reopen of a serious
finding is announced to owners and administrators.

**Settings.** `GET /api/v1/ci/settings` carries `reopen_on_decision` (on by
default) and `reopen_paused` (person, reopens, held merge requests).
`PUT` takes `reopen_on_decision` and, for owners only,
`resume_reopen_user_ids`.

**Exit under managed mode.** A verdict carries `decided_by: "github_check"`
when the platform posts it as the App check (an active installation, a
verified commit). A runner in managed mode then exits 0 after a successful
upload and the check decides; without it the job's exit decides (fail
closed). On GitLab the job's exit keeps deciding.

**Open (P0.2).** A GitHub check run per revision (`external_id` =
`run:revision`); the GitLab gate-job retry for jobs a pipeline execution
policy injected, with a project bot token, once per revision
(`gate_job_retried_revision`); the approval mode on GitLab; the merge
request note naming the role ("the security team"), never a value.


## 10. Amendment: the built-in policy warns, except for a frozen set of organizations (2026-12-17, scope fixed 2026-12-20)

A rule that fails pipelines is turned on by whoever needs it, never by
default. The built-in gate policy (`cirun.BuiltinGatePolicy`) keeps its
thresholds (new findings of high severity and above, KEV, live secrets) but
its mode is **warn** for every organization except the frozen set below: every reason, the fail-closed ones
included (no results, a failed capability, too many findings), is reported as
"would fail" and the run passes. The frozen set is the organizations whose pipelines had already got an
enforce verdict not taken from their own saved policy before 2026-12-18 UTC
(a run created before then with `policy.mode = enforce` and `policy.source`
other than `tenant`): they keep **enforce**, because switching them silently
would let through merges that are blocked today. The set is decided once per
organization from those runs and stored on the tenant
(`tenants.ci_builtin_enforce`; empty until first read); it never grows. A
policy that turns blocking on for one repository or business unit switches
only its own scope: it does not make the other repositories of the
organization block, and its verdicts are never read into the set. (The first
version derived the set from every enforce verdict, so one repository's
enforce verdict switched the whole organization for good, and the same
query read the organization's runs on every evaluation.) A saved mode (organization, business unit or repository policy) always wins,
and the flag is not read when the organization's own policy sets the
mode. Without the reader, or when reading fails, the mode is enforce (never a
silent switch to warn). Re-judging a run (section 9) uses its snapshot, so a
stored verdict keeps the mode it was judged with. A new policy whose mode is
left out starts from the organization's built-in mode. The Gate tab shows the
built-in mode and, under warn, one sentence saying pipelines are not failed
yet and how to enforce (Scanning > CI/CD > Gate > Set policy, mode Enforce).
