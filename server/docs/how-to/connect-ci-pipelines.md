# Connect CI pipelines without a stored secret

GitHub Actions, GitLab CI, Azure Pipelines, Bitbucket Pipelines, CircleCI and
Jenkins (with its OpenID Connect provider plugin) jobs can send scan results
and fail on the platform's gate using the identity their CI provider gives
them (OIDC). Nothing secret is stored in CI. Design: [RFC-051](../rfcs/RFC-051-ci-runner-identity-and-gate.md).

You need `scans:ci:write` (owners and administrators). Creating or changing a
trust configuration, and changing the CI settings, also need a recent sign-in
(step-up): the console asks for your second factor and retries, and the API
answers `403 STEP_UP_REQUIRED`. Gate policies and expected scans need
`scans:ci:policy`, which an AppSec custom role can carry (the **AppSec
engineer** template has it, with `scans:ci:override` for break-glass).

## 1. Add CI trust

**Discovery > CI/CD > Connections > Connect a CI provider** (the wizard; its
link to every rule opens the full trust form) (a four-step wizard: CI system,
organization and default branch, pipeline snippet, first run). When a trust
configuration already admits the organization, the wizard reuses it and shows
its snippet. The wizard's branch choice sets the trust's branch rules, and the
GitHub snippet follows it: with **Only the default branch** the workflow runs
on pushes to that branch only (no `pull_request` trigger), because a pull
request is matched as `pull/<number>` and would be refused. To scan pull
requests too, add `pull/*` to the branch rules and the `pull_request:` trigger
to the workflow. The fields:

- **Provider**: GitHub Actions, GitLab CI, Azure Pipelines, Bitbucket
  Pipelines, CircleCI or Jenkins. Each asks for what names your CI
  organization (sections 3a to 3d); there is never an issuer that stands for
  every customer of a provider. For a self-managed GitLab or a Jenkins
  controller, enter its issuer URL. For GitHub Enterprise Server enter
  `https://<host>/_services/token`, and for an enterprise with a customized
  issuer `https://token.actions.githubusercontent.com/<enterprise slug>`, in
  **GitHub Enterprise issuer** (the wizard covers github.com only). The
  platform fetches the issuer's keys over HTTPS through the outbound-request
  guard; an issuer on a private address needs its subnet opened by a platform
  administrator under console Settings > General > Private networks (or in
  `OPENCTEM_HTTPSEC_ALLOW_PRIVATE_CIDRS` on the API). "Test a destination"
  there shows what the issuer's name resolves to and whether it is reachable.
  When the issuer cannot be
  reached, keys fetched earlier keep verifying for at most 6 hours. When the
  platform cannot or must not reach the provider, paste its keys instead
  (**Signing keys**, below).
- **Signing keys**: **Fetch from the provider** (the default: the platform
  fetches the issuer's discovery document and keys, so it needs to reach the
  provider) or **Use keys I paste**. With pasted keys, job tokens are verified
  with those keys only and the platform never contacts the provider, even
  when it could. Paste the provider's whole key document (a JWKS,
  `{"keys":[...]}`, all keys):
  - GitLab: `https://<your GitLab>/oauth/discovery/keys`;
  - GitHub Actions: `<issuer>/.well-known/jwks`
    (`https://token.actions.githubusercontent.com/.well-known/jwks` for github.com);
  - other providers: the `jwks_uri` in `<issuer>/.well-known/openid-configuration`.

  The document is public key material and is shown back on the trust. It is
  checked when saved: at most 64 KiB and 10 keys, each an RSA key of at least
  2048 bits (RS256) or an EC P-256 key (ES256), with a unique `kid`, `use`
  absent or `sig`. A key carrying private parameters (`d`, `p`, `q`, `dp`,
  `dq`, `qi`, `k`) is refused. The trust card lists the key ids, their
  algorithm, when they were pasted and the last key that verified a token.
  **Rotation**: providers rotate their keys. A token signed with a key that is
  not pasted is refused with `CI_TOKEN_UNKNOWN_KEY` (never retried), the audit
  log records `ci_run.token_refused` (`unknown_key`, with the token's and the
  pasted key ids) and the organization's administrators get an alert (CI
  token refusals channel, e-mail), at most once an hour per trust. Paste the
  provider's current document again; pasting all its keys, including the next
  one it publishes ahead of a rotation, avoids the gap. The change is audited
  with the old and new key ids.
- **Check a sample token** (in the dialog): paste a token from a job of that
  pipeline. The platform verifies its signature against the issuer's keys and
  shows its claims, the repository, ref, commit and run it reads from them,
  and whether the rules admit it. The sample is not stored and its id is not
  recorded (the same token can still be exchanged); a sample that expired
  since is still checked and shown as expired.
- **Owners** and/or **Repositories**: at least one. `acme` admits every
  repository of the `acme` organization or group; `acme/api, acme/web` only
  those; `acme/*` one level, `acme/**` any depth.
- **Branches and tags** (optional): for example `main, feature/*, feature/**`;
  see Branch and tag patterns below. A GitHub pull request is matched as
  `pull/<number>`.
- **Environments**, **Events** (optional): require a deployment environment or
  limit trigger events.
- **Protected branches and tags only**: admits only jobs on a protected ref.
  GitLab says so in the token (`ref_protected`). GitHub tokens do not, so on
  GitHub the switch requires **Environments**: list deployment environments
  whose deployment branch rules admit only protected branches and tags, and
  run the scan job in one of them.
- **Admit fork pull requests**: leave off. Events such as
  `pull_request_target`, `workflow_run` and `issue_comment` can run fork code
  with your repository's identity (a comment job that checks out the
  commented pull request), so they are refused while this is off.
- **Default branch**: the fallback baseline. The run's default branch is,
  in order: a default branch an administrator set on the repository asset
  (never replaced automatically); else, for GitLab, the project's default
  branch as the organization's GitLab connection reads it when a connected
  group holds the project (see
  [GitLab merge request feedback](gitlab-merge-request-feedback.md)), which
  is then also recorded on the repository, replacing a default inferred from
  earlier runs or imported; else the repository's stored default branch;
  else this value. Without a stored default or a connection, set it to the
  repositories' real default branch: a run of any other branch never counts
  as a default-branch run, so a wrong value leaves the repository without a
  baseline and without findings closed by CI. Repositories with different
  default branches then need one trust configuration each.
- **Audience**: default `openctem:tenant:<organization id>`. Every provider
  but Azure Pipelines (one fixed audience) must use an audience that contains
  the organization id, so a token minted for one organization is refused by
  every other. GitHub and GitLab configurations saved with another audience
  were moved to the default on upgrade to v0.9.6 (migration
  `002127_ci_tenant_bound_audience`). For 90 days a pipeline that existed
  before may still request the old audience, until it requests the new one
  once; a new pipeline must use the new one. Otherwise the exchange is
  refused with `legacy_audience`. After the 90 days the old audience is
  refused like any wrong audience. The trust card shows the old audience and
  its end date.

The page then shows the pipeline snippet for the configuration.

The same through the API:

```bash
curl -X POST "$API/api/v1/ci/trust-configs" -H "Authorization: Bearer $SESSION" \
  -H 'Content-Type: application/json' \
  -d '{"name":"acme on GitHub","provider":"github","rules":{"owners":["acme"],"refs":["main","feature/*"]}}'
```

With pasted keys (a self-managed GitLab the platform does not reach):

```bash
KEYS=$(curl -s https://gitlab.example.com/oauth/discovery/keys)   # run where GitLab is reachable
jq -n --arg keys "$KEYS" '{name:"acme on GitLab", provider:"gitlab", issuer:"https://gitlab.example.com",
  rules:{owners:["acme"]}, key_source:"pasted", signing_keys:$keys}' |
curl -X POST "$API/api/v1/ci/trust-configs" -H "Authorization: Bearer $SESSION" \
  -H 'Content-Type: application/json' -d @-
```

### Branch and tag patterns

**Branches and tags** is a list; each entry is a pattern, and an empty list admits every branch and tag. `*` stands for any text within one part of a name (parts are separated by `/`) and `**` for any number of whole parts. The match is on the whole name, so `main` never admits `main2` or `evil/main`.

| You want | Write |
|---|---|
| One branch | `main` |
| A family of branches | `release/*`, `feature/*` |
| Ticket-key branches | `feature/PROJ-*` |
| Nested branches, any depth | `feature/**` (admits `feature/a` and `feature/team/x`, not `feature` itself) |
| A pattern in the middle | `feature/PROJ-*/**`, `team/*/feature/**`, `**/hotfix-*` |
| Every branch and tag | leave empty, or `**` |
| Every branch, no tags | `refs/heads/**` |
| Every tag | `refs/tags/**` |
| Tags of one shape | `refs/tags/v*` |
| Only protected branches | the **Protected branches and tags only** switch (on GitHub it needs **Environments**) |

An entry is tried against both the full ref (`refs/heads/main`, `refs/tags/v1.0`) and the short name (`main`, `v1.0`). A GitHub pull request is matched as `pull/<number>` (write `pull/*`), not on its source branch, which the author chooses. The form's **Check a branch** box shows which entry admits a name you type.

## 2. Run the scan in CI

The CI scanner is [openctemio/ci](https://github.com/openctemio/ci): the
`openctem-ci` binary, one signed image per tool (`ghcr.io/openctemio/ci-<tool>`)
and a bundle image (`ghcr.io/openctemio/ci`), a GitHub Action, GitLab CI
templates and examples for Azure Pipelines, Bitbucket Pipelines, CircleCI and
Jenkins. Capabilities: `sast` (opengrep with the signed OpenCTEM rules pack), `sca` (trivy), `secrets`
(betterleaks), `iac` (trivy), `container` (trivy). Pin a release tag (the
examples use `v0.7.0`, the release the console's snippets pin; v0.5.0 and
later need a platform release after v0.28.0, see
the public docs' CI reference) or a commit, never a branch.

### GitHub Actions

```yaml
name: Security
on:
  pull_request:
  push:
    branches: [main]

jobs:
  openctem:
    uses: openctemio/ci/.github/workflows/scan.yml@v0.7.0
    with:
      capabilities: sast,sca,secrets,iac
      api-url: https://openctem.example.com
      tenant-id: <your organization id>
    permissions:
      contents: read
      id-token: write # lets the job request its OIDC token
      security-events: write # the workflow's scan job asks for it, even without upload-sarif
```

Each capability runs in its own job and reports into one OpenCTEM CI run; a
final gate job asks the platform for the verdict. A single-job variant
(`uses: openctemio/ci@v0.7.0`) and every input are documented in
[openctemio/ci docs/github.md](https://github.com/openctemio/ci/blob/v0.7.0/docs/github.md).
Fork pull requests get no OIDC token from GitHub; the scan then runs without
uploading, which is intended.

### GitLab CI

```yaml
include:
  - remote: https://raw.githubusercontent.com/openctemio/ci/v0.7.0/gitlab/templates/all.yml

variables:
  OPENCTEM_API_URL: https://openctem.example.com
  OPENCTEM_TENANT_ID: <your organization id>
```

Each job requests an ID token with the audience
`openctem:tenant:<organization id>`, which must equal the trust configuration's
audience (GitLab 16.1 or later expands the variable in it). On a self-managed
GitLab the trust's issuer is the job's `CI_SERVER_URL` exactly, with its port
and path. When OpenCTEM uses a certificate from a private authority, add the
group variable `SSL_CERT_FILE` of type File with that authority and the public
roots; without it the first pipeline fails. Step by step, including older GitLab, private networks and
pipelines without internet access: [Run OpenCTEM security scans in GitLab CI/CD](gitlab-ci.md).

Merge requests from forks run in the fork's project by default, whose path does
not match your rules. If you run them in the parent project, turn on
**Protected branches and tags only** for configurations that must not admit
them.

### Azure Pipelines, Bitbucket Pipelines, CircleCI, Jenkins

See the [examples in openctemio/ci](https://github.com/openctemio/ci/tree/v0.7.0/examples)
(`azure-devops`, `bitbucket`, `circleci`, `jenkins`). In the trust configuration each of these providers asks
for what names your CI organization (Azure DevOps organization, Bitbucket
workspace, CircleCI organization, Jenkins controller issuer); Jenkins needs its
OpenID Connect provider plugin.

## Already have a tool's output file?

A job that already writes a file another tool understands does not need to
build a CTIS report. POST the file itself to
`/api/v1/ci/runs/{run_id}/results` with the token from the OIDC exchange
(`Authorization: Bearer <token>`); the format is read from the content
(`Content-Type: application/sarif+json` also marks a SARIF file). Every
format the platform's importers read is accepted: SARIF 2.1.0 from any
analyzer (CodeQL, semgrep, trivy, ...), semgrep, trivy, grype, gitleaks,
nuclei and ZAP output, an SBOM, OSV scanner results, a DefectDojo Generic
Findings export, a VEX document, and the others listed in
`docs/architecture/finding-import.md`, or a ZIP of several such files.

Already have SARIF? POST it with the token from the OIDC exchange:

```bash
curl -sf -X POST "$OPENCTEM_URL/api/v1/ci/runs/$RUN_ID/results" \
  -H "Authorization: Bearer $RUN_TOKEN" \
  -H "Content-Type: application/sarif+json" --data-binary @results.sarif
```

The same rules as for a CTIS report hold: everything is filed on the run's
repository (a repository the file names, such as SARIF
`versionControlProvenance`, is ignored), and the branch, commit and pull request come from the verified
token, never from the file. Findings the file puts on any other asset (a
host, a domain, an image, another repository) are not ingested; the response
counts them in `findings_dropped_out_of_scope`. A VEX document is stored on
the repository's matching findings only and never closes a finding. Files
are read under the same limits as a person's import (no XML entities, size,
depth and archive limits).

File paths are made relative to the repository before the findings are
keyed, so a tool that writes the job's absolute paths keys the same finding
as a scan of the same file from anywhere else: `./src/a.py` and `src\a.py`
become `src/example.py`, and an absolute path is cut after the checkout directory,
found by the repository's own path (GitLab `/builds/group/project/src/a.py`,
also with a runner's `<runner>/<slot>/` directories; GitHub Actions
`/srv/runner/work/api/api/src/a.py` or `D:\a\api\api\src\a.py`). An
absolute path that names neither stays as it is: run the tool from the
checkout with relative paths when the job clones somewhere else.

## 4. The verdict

After the scans `openctem-ci` asks `POST /api/v1/ci/runs/{id}/evaluate` and prints
the verdict, each blocking finding with its file and line, and links to the run
and the findings. The job exits 1 when the verdict is `fail`.

What fails is set under **Gate policy** (organization, business unit or
repository): the severity threshold, KEV, an EPSS threshold, and whether only
new findings count (the default: compared with the pull request's base branch
when it is a release line, otherwise the default branch). **Dependency and
image vulnerabilities block only when a fix exists** (`fixable_only`, off by
default; turning it on needs a fresh sign-in) lists the ones with
no known fix without blocking; CISA KEV still fails. A fix is known when the
scanner, the CVE catalog or the upgrade advice names a version that is not the
installed one or older; a version of another release line counts. Committed
secrets always fail; false positives and approved suppressions are always
honored, accepted risks until their end date; a scanner that fails to run fails the job. **Warn** mode reports what
would fail and passes.

**Exceptions and their approvals.** The gate honors an approved exception
(suppression rule) only when as many people approved it as your organization
asks today for a finding this serious. Otherwise the finding counts, and its
message says that an exception matches it but a second approval is missing. Open
the run in the console with permission to read exceptions to see which one,
then ask somebody else to approve it. Two things to know:

- A sensor that judges results on its own, without asking the platform, uses
  the list of approved exceptions as it is and does not check the number of
  approvals.
- A finding an exception closed earlier stays closed and does not count.

When a release cannot wait, **Break-glass** lets one commit pass for a limited
time (at most 7 days) with a reason. It needs the full commit id (40 or 64
hex characters) and covers exactly that commit; it is audited, and so is each run it lets through. Every
owner and administrator is notified in-app when it is created and each time
it is used, and so are channels subscribed to **CI Break-glass**. A burst of
refused token exchanges raises **CI Token Refusals**.

The upload answers with `known`: the results of that report that already
carry a decision (false positive, duplicate, accepted risk that has not
ended, approved suppression rule), by index. `openctem-ci` leaves them out of
its log, SARIF and merge request report; the platform still records them.
The list holds at most 10,000 results; `known_total` counts them all and
`known_truncated` says when some were left out (those are shown, not hidden).
Every accepted risk has an end date (90 days unless set, at most a year), and
the gate counts the finding again once it passes.

The CI runner does not let the scanned tree hide its own results: SAST runs
with `--disable-nosem` and `--x-ignore-semgrepignore-files`, and scanner
configuration and ignore files in the tree are not read. Inline ignore
comments, `.semgrepignore` patterns and `.openctem.yml` exceptions become
pending suppression requests from a default-branch run of a verified commit,
and count until approved. A secret is sent as `HMAC-SHA256` of its raw value
under a key the exchange hands the job (CTIS fingerprint `secretHMAC/v1`); the
raw value never leaves the job. The platform keys the finding on it and does not store or return the hash.

A repository with an expected-scan list (**Coverage**, **Expect**) fails a
run when no job of its pipeline did one of the expected scans
(`missing_capability`, "Expected scan missing"). What counts is the scan that
was done, not what its tool could also do: a job that scans infrastructure
code is no dependency scan, even with the same tool. Two cases are a note and
never fail:

- `capability_not_stated`: a tool that can do the scan ran, and its results do
  not say what it did. `openctem-ci` before 0.4.0 and uploaded files do not
  say it; run the scan as a job (`scan --capability sca`).
- `capability_not_seen_yet`: jobs that report in runs of their own (without
  `--aggregate`) may still do it. If none does, Coverage lists the gap.

A failed scan is reported once, as failed. When a later attempt of the
pipeline runs another scan with the same tool, the failed one stays failed:
run its own job again, or start a new pipeline.

The verdict request also carries each capability's state as the job saw it
(`capabilities: [{name, tool, state, reason}]`). Any state but `uploaded`
(`failed`, `partial`, `not_uploaded`, `missing`, or one the platform does not
know) fails the run with `capability_failed` ("Scan did not reach the
platform"), naming the capability and its reason, whatever the job's
`scan_failures` count says. At most 64 states are read; a runner that sends
none is judged as before.

When the platform cannot decide, `--fail-on <severity>` (`fail-on` input,
`OPENCTEM_FAIL_ON` on GitLab) makes `openctem-ci` judge locally instead.

## 5. Where pipelines show up

Each workflow file of each repository that ran with OIDC appears on the
**CI/CD integration** page (Discovery > CI/CD), as a CI pipeline (the branch
never adds a row), with its runs and the repositories' coverage. A pipeline's badge
says how it ran, never "offline":

| Badge | Meaning |
|---|---|
| Running | a run started less than six hours ago and is not evaluated yet |
| Fresh | it ran within its expected cadence |
| Stale | it missed two scheduled cycles, or has been silent for three times its usual interval (7 to 30 days) |
| Failing | its last default-branch run failed the gate |
| Degraded | scanners failed in its last run, or its runner is older than the minimum supported version. Open the pipeline: it says which scanner failed, why, and what to do ([A degraded pipeline](#a-degraded-pipeline)) |
| Archived · Revoked · Never | inactive: idle for 90 days, its trust configuration was disabled or deleted, or only fork runs so far. Hidden unless you show inactive rows; nothing is deleted, and the next run brings it back |

Disabling or deleting a trust configuration revokes its pipelines and stops
the upload tokens of their running jobs at once.

## 6. No API keys in CI

CI jobs authenticate only with their OIDC identity. The former `runner` sensor
type (a sensor API key stored in CI) was removed: such sensors and their keys
were deleted on upgrade (migration `001146`) and new ones cannot be created.
Delete any `API_KEY` secret left in your CI settings. **Require OIDC for CI**
(under **Connections > Organization rules**, on for organizations created
since it exists) also refuses the key of any one-shot (standalone) sensor
(`403 ci-oidc-required`, audited).

### A configuration's Health

Open a configuration under **Connections**: **Health** says in one line how it is doing (for example "Healthy: no job refused since the rules changed", or "2 kinds of job refused in the last 7 days"), then when it last let a job in.

Every refused job is checked again against the rules as they are now. This is display only: nothing is admitted or re-run, and the next run is judged by the exchange as always. Identical jobs (same repository, branch or tag, event and reason) are one row with how many jobs and when the first and last came.

- **Still refused**: jobs the current rules would still refuse, with the reason they would get now and a fix. A fix opens **Rules** with the change filled in and changes nothing until you save. For a branch in a folder you can allow the exact branch (`feature/PROJ-7-template-mr`) or its family (`feature/*`).
- **Allowed by the current rules** (folded): jobs refused before a rule change that the rules now let in, each with the entry that admits it ("Now allowed by feature/*"). They no longer count as refused anywhere on the page.

A job refused for something no rule decides (a replayed token, missing claims, a pending repository approval, a run cap) stays under Still refused. A refusal recorded before this check existed is checked only for GitHub and GitLab, and moves to Allowed only when the rules certainly admit it. A GitLab merge request pipeline is checked on its source branch (`refs/heads/<source>`), as the exchange does.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `CI_TOKEN_NOT_TRUSTED` (`The CI token was not accepted: the trust configuration accepts only ...`) | The token verified but a rule refused it. On a self-managed issuer the message names the rule and quotes the job's own value that did not match (for a pipeline file, the exact `ci_config_ref_uri` or `job_workflow_ref`, such as `gitlab.example.com/grp/proj//.gitlab-ci.yml@refs/heads/main`); `details.reasons` lists the rule codes. **Recent refused pipelines** shows the same value next to the configuration that refused it, and for a pipeline file or a branch offers to add it (`POST /api/v1/ci/trust-configs/{id}/allow` with the refusal's id, same permission, recent sign-in and audit as editing the configuration) |
| `CI_TOKEN_NOT_TRUSTED` (`The CI token was not accepted. Check that ...`) | The token did not verify, or no trust configuration has its issuer: a wrong audience or tenant id, an expired token, or an issuer that differs from the configured one (a trailing slash, another host name). These never reach the audit log (anyone can send a token), but the organization keeps a short record per issuer: **Tokens refused before verification** (`GET /api/v1/ci/trust-refusals/unverified`) lists the issuer the token named, the reason, how often and when, and the configured issuer nearest to it with the difference |
| `CI_TOKEN_AUDIENCE_MISMATCH` | The job's token was made for another audience. **Connections** says so on the connection and shows the right value with **Copy**: put it in the job (GitLab: `id_tokens`, `aud`). A space or a line break pasted together with the organization id does no harm; one inside it does. After 20 such refusals the administrators get the alert "CI jobs refused" |
| `503 CI_ISSUER_UNAVAILABLE` | The platform could not fetch the CI provider's signing keys. For a self-managed issuer `details.cause` and the message name the class (for GitHub, gitlab.com and other hosted services the job gets a plain retry message and only the organization's record names it): `blocked_address` (the provider's host resolves to a private address the platform does not connect to: a platform administrator opens it under Settings > General > Private networks in the platform console), `dns`, `tls` (a private certificate authority or a wrong certificate), `timeout`, `issuer_mismatch` (the provider's discovery document names another issuer), `http_status`, `key_not_found` (keys just rotated) or `unreachable`. The same cause is shown under Tokens refused before verification. No address is ever named. A trust can also use pasted signing keys instead of fetching them |
| `CI_TOKEN_UNKNOWN_KEY` | The trust uses pasted signing keys and the token is signed with another key: the provider rotated its keys. Paste its current key document in the trust (**Signing keys**) |
| `REPORT_OUT_OF_SCOPE` | The report names an asset other than the job's repository |
| Every finding counts as new | The default branch was never scanned: run the pipeline on the default branch once |
| `CI_TOKEN_PIPELINE_IDENTITY` | The token carries no repository/project id or no usable workflow path |
| `CI_TOKEN_PIPELINE_CAP` | The organization has the most CI pipelines it may have; existing pipelines keep running |
| `organization_mismatch` in the audit log | The token's organization (Azure `org_id`, CircleCI `org-id`, Bitbucket `workspaceUuid`) is not the one the trust names |
| `repository_binding` in the audit log | Bitbucket: another repository of the workspace already reports under that name |
| `ssh_rerun` in the audit log | CircleCI: a re-run with SSH access, never admitted |
| `missing_claims` on CircleCI or Jenkins | No commit was reported (CircleCI), or the Jenkins claim templates `repository` and `branch` are missing |
| `403 RUNNER_OUTDATED` on the exchange | The `openctem-ci` release is older than the platform's minimum CI runner release (`CI_RUNNER_MIN_VERSION`, versions.yaml `ci.min`, v0.4.0 by default). The message names the release to pin and the exact `uses:` or `include` line |
| `legacy_audience` in Recent refused pipelines | During the 90 days, a pipeline that is new, or that already used the new audience once, requested the old audience: update it to the current snippet. After the 90 days the old audience no longer verifies at all, so nothing is listed and the job sees only `401` |
| GitHub: "The nested job 'scan' is requesting 'security-events: write'" | Grant `security-events: write` to the job that calls the reusable workflow |
| `401` on upload after a long scan | The 15-minute run token expired; shorten the time between the token exchange and the verdict |
| The job cannot reach OpenCTEM, trivy cannot download its database, a private CA, a read-only file system or another user than the image's | The runner's environment: see [GitLab CI troubleshooting](gitlab-ci.md#the-runners-environment); the same variables apply to the other CI systems |

### A degraded pipeline

A pipeline is **Degraded** when its last evaluated run reported a scanner
that did not finish cleanly, or when its runner is older than the minimum
supported release. The list row names the reason; open the pipeline
(**Overview**, **Execution issues**) or the run (**Scan failures**) for one
line per problem:

- `Scanner <capability> (<tool>) <what happened>: <why and what to do>`, for
  each capability the job reported as not clean. The run's verdict carries the
  same list (`scan_problems`), and the pipeline detail returns the last
  evaluated run's (`GET /api/v1/ci/pipelines/{id}`, `scan_health`).
- `Runner <version> is older than the minimum <min>; update the image from the
  Pipeline snippet (recommended: <latest>)`. The pipeline returns both
  versions (`min_version`, `latest_version`).

What happened (`state`):

| State | Meaning |
|---|---|
| `failed` | the scanner failed |
| `partial` | it stopped part way; what it found before failing was uploaded, marked partial (never read as a clean scan) |
| `not_uploaded` | it ran, but its results did not reach OpenCTEM |
| `missing` | it did not run: the job recorded no result for it (for example the scan step was skipped or removed) |
| `failed_earlier` | it failed in an earlier attempt of the same pipeline run, and no report of it arrived since |

Why (`reason`, a fixed word the CI runner sends; the scanner's own message
stays in the job log):

| Reason | What to do |
|---|---|
| `scan_failed` | The scanner exited with an error. Open the job log for its message: a wrong scanner setting, for example, shows there |
| `timeout` | The scanner ran out of time. Raise the job timeout or narrow what it scans (paths, excluded folders) |
| `redaction_failed` | Its output could not be cleaned of secrets, so nothing was sent. The job log names the file it stopped on |
| `cache_in_checkout` | The scanner cache is inside the repository checkout. Move the cache folder outside the checkout |
| `tool_missing` | The capability's tool is not installed on the runner. Use the capability's image from the Pipeline snippet (each capability has its own), or install the tool in your own image. Runners released after v0.6.0 send it; older ones send `scan_failed` |
| `no_oidc` | The job has no OIDC token. GitLab: `id_tokens`; GitHub: `permissions: id-token: write`, as in the Pipeline snippet |
| `not_configured` | Reporting to OpenCTEM is not set up in the job. Copy the variables from the Pipeline snippet |
| `http_<status>` | OpenCTEM answered the upload with that status. The job log has the message |
| `refused` | OpenCTEM refused the upload: check that the trust configuration admits the job, then run it again |
| `network` | The upload could not reach OpenCTEM: check that the runner can reach the platform address |

A runner that reports only a count of failed scanners (`scan_failures`)
names none: the console then says so and points to the job log of the last
run. Update the runner image to get one line per scanner. The state and
reason words are labels the job sends: they are sanitized and capped
(64 characters, 64 capabilities) and never carry file paths or scanner
output.
