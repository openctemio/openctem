# Run OpenCTEM security scans in GitLab CI/CD

This guide connects a GitLab project (gitlab.com or self-managed) to OpenCTEM so
every merge request and default-branch pipeline is scanned, results land in
OpenCTEM, and the pipeline passes or fails on your organization's gate.

**No secret is stored in GitLab.** The job proves who it is with the ID token
GitLab issues for it (OIDC), exchanges it for a run token that lives at most
15 minutes and is valid for that one run of that one project, and uploads only
scan results. Source code never leaves the runner. Background:
[CI runner identity](../architecture/ci-runner-identity.md),
[RFC-051](../rfcs/RFC-051-ci-runner-identity-and-gate.md). GitHub Actions and
the shared concepts: [Connect CI pipelines](connect-ci-pipelines.md).

## What you need

- OpenCTEM: the `scans:ci:write` permission (owners and administrators), and a
  recent sign-in: saving a trust configuration asks for your second factor.
- GitLab 16.1 or later: the templates set the token audience with a CI/CD
  variable (`aud: openctem:tenant:$OPENCTEM_TENANT_ID`), which GitLab expands
  from 16.1 on. GitLab 15.7 to 16.0 has `id_tokens` but sends the variable
  name literally, and every job is refused: override `id_tokens` with the
  literal audience (see [Custom audience](#custom-audience-or-gitlab-before-161)).
- A GitLab runner with the Docker executor (or Kubernetes) that can pull the
  `ghcr.io/openctemio/ci-*` images and reach your OpenCTEM API over HTTPS.
- Self-managed GitLab only: the OpenCTEM API must reach your GitLab's
  `/oauth/discovery/keys` over HTTPS to verify tokens (see
  [Self-managed GitLab](#self-managed-gitlab)).

## 1. Trust the GitLab project in OpenCTEM

**Discovery > CI/CD > Connections > Connect a CI provider** (the wizard; its
link to every rule opens the full trust form):

| Field | What to enter |
|---|---|
| Provider | **GitLab CI** |
| Issuer | `https://gitlab.com`, or your GitLab URL for self-managed: exactly the job's `CI_SERVER_URL`, with its port and path, e.g. `https://example.com:8443/gitlab` |
| Owners | your group path, e.g. `acme` (admits every project of the group) |
| Repositories | or specific projects: `acme/api, acme/web`; `acme/*` one level, `acme/**` any depth |
| Branches and tags | optional, e.g. `main, release/*` (a merge request matches on its source branch) |
| Environments / Events | optional: require a deployment environment or limit pipeline sources |
| Admit fork merge requests | leave **off** |
| Default branch | the projects' default branch, usually `main`. When a GitLab group holding the project is connected for merge request feedback, OpenCTEM reads each project's real default branch through that connection, records it on the repository (replacing a default that was inferred from earlier runs, never one an administrator set) and this value is only the fallback. Without a connection it must match: a push to any other branch is never a default-branch run, so with `main` here a project whose default branch is `master` gets no baseline, closes no findings and every merge request finding counts as new; projects with different default branches then need one connection each (narrow each with Repositories) |

Save. The page shows your **organization ID** and a ready `.gitlab-ci.yml`
snippet whose `aud` (audience) is `openctem:tenant:<organization ID>`.

The same through the API:

```bash
curl -X POST "$OPENCTEM_API_URL/api/v1/ci/trust-configs" \
  -H "Authorization: Bearer $SESSION" -H 'Content-Type: application/json' \
  -d '{"name":"acme on GitLab","provider":"gitlab","issuer":"https://gitlab.com",
       "rules":{"owners":["acme"],"refs":["main","release/*"]}}'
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

An entry is tried against both the full ref (`refs/heads/main`, `refs/tags/v1.0`) and the short name (`main`, `v1.0`). A GitLab merge request pipeline whose token carries the source branch as its `ref` is matched on that branch; a detached merge request pipeline carries `refs/merge-requests/<number>/head` and is matched as `merge-requests/<number>` (write `merge-requests/*`). The form's **Check a branch** box shows which entry admits a name you type.

## 2. Add two CI/CD variables in GitLab

**Project (or group) > Settings > CI/CD > Variables**:

| Key | Value | Notes |
|---|---|---|
| `OPENCTEM_API_URL` | `https://openctem.example.com` | your OpenCTEM URL |
| `OPENCTEM_TENANT_ID` | the organization ID from step 1 | not a secret |

Do **not** add an API key: the ID token replaces it.

## 3. Include the templates

The scanner is [openctemio/ci](https://github.com/openctemio/ci) (`openctem-ci`
and one signed image per tool). Its GitLab templates request the ID token,
run the scan, write GitLab security reports and ask OpenCTEM for the verdict.

```yaml
include:
  - remote: https://raw.githubusercontent.com/openctemio/ci/v0.7.0/gitlab/templates/all.yml
```

The jobs run in the `test` stage and the gate in `.post`. If your
`.gitlab-ci.yml` lists its own `stages:`, keep `test` in the list, or GitLab
refuses the whole pipeline ("chosen stage does not exist").

A GitLab that cannot reach `raw.githubusercontent.com` (no internet access)
cannot load a `remote` include: mirror the
[openctemio/ci](https://github.com/openctemio/ci) repository into your
GitLab and include the same tag from there:

```yaml
include:
  - project: tools/openctem-ci        # your mirror
    ref: v0.7.0
    file: gitlab/templates/all.yml
```

Its jobs still pull `ghcr.io/openctemio/ci-*` images pinned by digest; a
runner without internet access needs those images in a registry it can
reach (mirror them with their digests).

`all.yml` runs `openctem-sast` (opengrep), `openctem-sca` (trivy),
`openctem-secrets` (betterleaks) and `openctem-iac` (trivy) in parallel, reports
them into one OpenCTEM run, and judges them once in `openctem-gate` (stage
`.post`). To pick jobs, include `sast.yml`, `sca.yml`, `secrets.yml`, `iac.yml`
or `container.yml` (scans `$OPENCTEM_SCAN_IMAGE`) instead. Pin the include to a
release tag (or a commit), never `main`, and review it before including it: it
runs in your pipeline with your project's identity.

Optional variables: `OPENCTEM_FAIL_ON` (local gate threshold when the platform
cannot decide), `OPENCTEM_SCAN_ARGS` (extra `openctem-ci scan` flags, e.g.
`--target services/api`), `OPENCTEM_DISABLED` (`"true"` turns every job off),
`OPENCTEM_CAPABILITIES` (the capabilities `openctem-gate` requires, default
`sast,sca,secrets,iac`; a job left out of the pipeline must be left out here too)
and `OPENCTEM_ON_UPLOAD_ERROR` (`fail` keeps a job failing when OpenCTEM cannot be
reached; by default the job passes with a loud warning that its results were not
uploaded, so set `fail` for a protected branch that must never pass unjudged).
An administrator can decide the same for the organization, a business unit or one
repository with **Fail the job when the platform cannot be reached** in the gate
policy (off by default, only where the policy blocks merges). It counts from the
job's sign-in on, and then wins over `warn` in the pipeline.
Full reference: [openctemio/ci docs/gitlab.md](https://github.com/openctemio/ci/blob/v0.7.0/docs/gitlab.md).

What the jobs do: run the scanners on the checkout, convert the output to CTIS
on the runner, exchange `OPENCTEM_ID_TOKEN` for a run token, upload the
results, ask the platform for the verdict, print it with each blocking finding
(file, line, link), and exit `1` when the verdict is `fail` (`2` when a scan
cannot be trusted). Each job also writes the GitLab security report of its
capability, so findings appear in the merge request security widget.

## 4. Make the gate block merges

- Exit codes are `0` pass, `1` gate failed, `2` scan not trustworthy. To report
  without blocking during rollout, allow exit code `1`:
  ```yaml
  openctem-gate:
    allow_failure:
      exit_codes: [1]
  ```
  Remove it to **enforce** the gate, then turn on **Settings > Merge requests >
  Pipelines must succeed**.
- What fails is set in OpenCTEM under **Discovery > CI/CD > Gate** (organization, business unit or repository; `scans:ci:policy`):
  severity threshold, KEV, EPSS, and whether only **new** findings count
  (default: compared with the default branch). Committed secrets always fail;
  false positives and approved suppressions never do (an exception with
  [enough approvals](connect-ci-pipelines.md)), and accepted risks do
  not until their end date. A project with expected scans (**Coverage**,
  **Expect**) fails a pipeline that drops one. **Warn** mode reports what
  would fail and passes.
- When a release cannot wait, **Break-glass** lets one commit pass for a limited
  time with a reason. It is audited, and so is every run it lets through.
- With the project's group connected for merge request feedback, a merge request
  that reached the default branch without a passing verdict is announced as **CI
  Ungated Merge** (Settings > Notifications).

## 5. Run it once on the default branch

The "new findings only" gate compares a merge request with the default branch.
Until the default branch has been scanned once, every finding counts as new, so
run the pipeline on `main` first (push, or **Build > Pipelines > Run pipeline**).

## 6. Check it in OpenCTEM

- **Discovery > CI/CD**: one row per project and workflow file (branches never
  add rows), with its last run, gate result and runner version.
  A pipeline is shown as Running, Fresh, Stale, Failing or Degraded, never
  "offline". A Degraded pipeline says which scanner failed, why and what to
  do when you open it; the words are listed in
  [A degraded pipeline](connect-ci-pipelines.md#a-degraded-pipeline).
- Open the row for its runs, branches and gate trend; findings appear on the
  project's repository asset.
- **Coverage** (CI pipelines): which repositories have fresh SAST, SCA and
  secret scanning, and which have none.

## Self-managed GitLab

- Enter your GitLab URL as the **Issuer** in step 1 (for example
  `https://gitlab.example.com`). It must match the `iss` claim exactly: that
  is GitLab's external URL, the job's `CI_SERVER_URL`, including a port other
  than 443 and a path when GitLab is served under one
  (`https://example.com:8443/gitlab`). Print `echo $CI_SERVER_URL` in a job
  when unsure. OpenCTEM reads `<Issuer>/.well-known/openid-configuration`
  and the keys it names; a GitLab behind a reverse proxy must publish its
  external URL there, not an internal one.
- By default OpenCTEM fetches your GitLab's signing keys over HTTPS through
  its outbound-request guard. A GitLab on a private address needs its subnet
  opened: a platform administrator adds it under console Settings > General > Private
  networks (for example `10.20.0.0/24`, note "GitLab"; applied without a
  restart), or the operator sets `OPENCTEM_HTTPSEC_ALLOW_PRIVATE_CIDRS` on the
  API. "Test a destination" on that page resolves the GitLab host name and
  says which range would open each address. Its certificate must be trusted by the API (a public
  CA, or your CA added to the API container).
- When the platform cannot or must not reach your GitLab, choose **Use keys I
  paste** under **Signing keys** in the trust: open
  `https://<your GitLab>/oauth/discovery/keys` and paste the whole document
  (all keys). Tokens are then verified with those keys only and OpenCTEM
  never contacts your GitLab. When GitLab rotates its signing key, jobs are
  refused with `CI_TOKEN_UNKNOWN_KEY` and the administrators are alerted:
  paste the current document again.
- A custom audience in the trust configuration replaces
  `openctem:tenant:<id>`; it must contain the organization id. Set the same
  value in `id_tokens` (next section).

### Custom audience, or GitLab before 16.1

The templates ask for the audience `openctem:tenant:$OPENCTEM_TENANT_ID`. For
a custom audience, or on GitLab 15.7 to 16.0 (which does not expand variables
in `aud`), set the literal audience on every job of the template. The
console's pipeline snippet does this for a configuration with a custom
audience:

```yaml
.openctem-audience: &openctem-audience
  id_tokens:
    OPENCTEM_ID_TOKEN:
      aud: openctem:tenant:<organization ID>   # or your custom audience
openctem-sast: *openctem-audience
openctem-sca: *openctem-audience
openctem-secrets: *openctem-audience
openctem-iac: *openctem-audience
openctem-gate: *openctem-audience
```

GitLab merges these keys into the included jobs; nothing else of them
changes.

### Every project on this GitLab

On a self-managed GitLab, a trust configuration can accept every project
without naming its groups ("Every project on this GitLab",
`rules.all_repositories`; not available for gitlab.com). Any user of your
GitLab can create a personal project, so a project seen for the first time is
not trusted on sight: it is listed under **New repositories**, grouped by
top-level group, and its jobs are refused with
`CI_TOKEN_REPOSITORY_PENDING_APPROVAL` until you approve it. The list is
the **New repositories** tab of the connection (**Discovery > CI/CD >
Connections**, open the connection); every decision there asks first and
shows the full path, and for a project how many of its jobs were refused.
To set it up, open the connection's **Rules** (or **Connect a CI
provider**, then **Fill in every rule yourself**), enter your GitLab address
and turn on **Accept every project on this GitLab** (the API equivalent is
`"rules":{"all_repositories":true}`). Turning it off keeps the projects and
groups you approved as the connection's list. The same decisions through
the API:
`POST /api/v1/ci/trust-configs/<id>/new-repositories/decisions` with
`{"decision":"approve","items":[{"kind":"project","name":"acme/api"}]}`
(`kind` `group` for a whole top-level group; `block` and `unblock` likewise). Approve the
project, or the whole group (every current and future project of that group
is then accepted with no further step), or block either (refused with
`CI_TOKEN_REPOSITORY_BLOCKED`, reversible). Several items can be decided at
once. Only approved projects are added to scope. An approval binds to the
project and namespace ids that were seen: if the path changes hands
afterwards, the new project's jobs are refused. A group lists at most 25
pending projects; past that its new projects are refused without being
listed until you decide some of them. Creating such a configuration,
or switching an existing one to every project, always switches on "Protected branches and tags only" and "Notify me when a
new group asks" (one notice per new top-level group, at most a few an hour
with a count of the held-back ones), whatever the form sends; an administrator
can turn either off afterwards by editing the configuration again.

Approving a whole group trusts its name. A GitLab token carries no top-level
group id, so if the group is renamed or deleted and its name is taken by
someone else, a subgroup that was never seen before is accepted under the
approved name. Approve single projects when you do not control who owns the
group. Anyone who can create top-level groups on your GitLab can also fill the
New repositories list with new groups; block such a group in one step to clear
its rows.

## Security notes

- Nothing reusable is stored in GitLab. Each ID token belongs to one run: it
  can be exchanged again (at most five times, while valid) only for that same
  run, and the run token expires after 15 minutes.
- A run can only report on its own project. Branch, commit and merge request
  are taken from the verified token, not from the uploaded report.
- Fork merge requests run in the fork's project by default and do not match
  your rules. If you run them in the parent project, keep **Admit fork merge
  requests** off, or restrict the configuration to protected branches and tags.
- Disabling or deleting the trust configuration stops new uploads at once,
  including jobs that are running.
- **Protected refs only.** Turn on **Protected branches and tags only** in the
  trust configuration so that only pipelines on protected branches and tags
  (GitLab's `ref_protected` claim) get a token: a developer who can push an
  unprotected branch cannot then send results as the project.
- **Least privilege of the run token.** The token the job receives works only
  for its own run's results, baseline comparison and verdict. It cannot read
  findings or assets, call any other API, or act on another run; it expires
  after 15 minutes and is renewed only for the same job.
- **Budgets.** A run accepts at most 200 reports, and a pipeline may start at
  most 300 runs an hour (every job is a run); beyond that the exchange is
  refused (`CI_TOKEN_PIPELINE_RATE`) and audited. A busy repository raises its
  connection's limit with `rules.max_runs_per_hour` (10 to 5,000) on the trust
  configuration, or has its jobs share one run (aggregate).
- **Secrets in results.** `openctem-ci` masks a secret before it leaves the job
  and sends a keyed hash of the raw value (`secretHMAC/v1`, under a key the
  exchange hands the job). The platform stores only a short masked preview and
  a keyed fingerprint, never the value, whatever the upload contains.
- **Ignore comments are claims.** SAST runs with `--disable-nosem` and
  `--x-ignore-semgrepignore-files`, and scanner configuration and ignore files
  in the project are not read. Inline ignore comments and `.semgrepignore`
  patterns become pending suppression requests from a default-branch
  pipeline, and count until approved.
- **Pinned, verified images.** The templates run the per-tool images of the
  pinned `openctemio/ci` release; images are cosign-signed with SBOMs (see
  [openctemio/ci docs/images.md](https://github.com/openctemio/ci/blob/v0.7.0/docs/images.md)).
- **Minimum runner version.** A release older than the platform's minimum
  supported version is refused (`403 RUNNER_OUTDATED`): update the pinned tag.
- **Enforce the gate.** If you started with `allow_failure: exit_codes: [1]`,
  remove it once findings are triaged so a failing verdict blocks the merge.
- **Audit.** Every exchange (admitted or refused, with the reason), upload,
  verdict and break-glass is in **Settings > Audit log**; administrators are
  notified of each break-glass and of bursts of refused tokens.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `CI_TOKEN_NOT_TRUSTED` (`The CI token was not accepted. Check OPENCTEM_TENANT_ID ...`) | No trust configuration admits the project or branch, the `aud` is not `openctem:tenant:<OPENCTEM_TENANT_ID>`, the tenant id is wrong, or the token expired. **Discovery > CI/CD > Connections** ("N jobs refused: see why" opens Recent refused pipelines; each configuration's Health lists its own) shows the rule and the fix; the audit log has it too (`ci_run.token_refused`), except for tokens that did not verify (unknown issuer, wrong audience, expired, keys unreachable), which are listed per issuer and cause under Tokens refused before verification on the same tab, each with its fix. A rule refusal quotes the job's own value, such as its `ci_config_ref_uri`, so a pipeline file missing from Pipeline definitions is visible in the job log |
| `CI_TOKEN_AUDIENCE_MISMATCH` | The job's `id_tokens` `aud` is not the audience of the trust configuration. Set `aud: openctem:tenant:<OPENCTEM_TENANT_ID>` (or the audience shown on the trust configuration); the message quotes the token's own `aud`. "The token was made for another organization id than the one in OPENCTEM_TENANT_ID" means that the two ids in the job differ: copy both from the same organization. A value that contains an id is left out of the message, because no error text shows ids |
| `CI_TOKEN_EXPIRED` | The token expired before it was exchanged: exchange it at the start of the job. If the token's `exp` and the platform time in the message differ by more than a minute although the job just started, a clock is wrong: enable NTP on the GitLab server and the platform |
| `CI_TOKEN_CLOCK_SKEW` | The token is issued in the future by the platform's clock (one minute is allowed): enable NTP on the GitLab server and the platform |
| `CI_TOKEN_LIFETIME_TOO_LONG` | GitLab ID tokens expire with the job timeout; the platform accepts at most 24 hours. Lower the job's timeout |
| `CI_ISSUER_UNAVAILABLE` with cause `tls` | The platform does not trust GitLab's certificate, usually one from a private certificate authority. On the API server (and the worker), mount a PEM bundle holding the public roots plus your authority and set `SSL_CERT_FILE` to it, or mount the authority's certificate in a directory and set `SSL_CERT_DIR=/etc/ssl/certs:<that directory>`; restart. The same trust serves the merge request feedback calls to GitLab |
| `CI_ISSUER_UNAVAILABLE` with cause `discovery_invalid` | GitLab answered, but `/.well-known/openid-configuration` names a `jwks_uri` that is not https or is on another host or port (usually `external_url` set to http or to an internal name behind a reverse proxy). Set `external_url` to the https address jobs use and run `gitlab-ctl reconfigure` |
| `CI_TOKEN_REPLAY_LIMIT`, `CI_TOKEN_REPLAY_RUN_CLOSED` | The job's ID token was already exchanged five times, or its run already has its verdict: rerun the job for a new token |
| `CI_TOKEN_REPLAY` | A different token under an ID token id already used, or a token presented to another organization: refused and audited at high severity |
| `the gitlab OIDC token was already exchanged` (openctem-ci v0.3.0 and older) | The first exchange of the job failed and the CLI hid why; update the pinned `openctemio/ci` release, which prints the real cause |
| `id_tokens` is ignored / `OPENCTEM_ID_TOKEN` is empty | GitLab older than 15.7, or the variable name differs from the one under `id_tokens` |
| `403 RUNNER_OUTDATED` on the exchange | The pinned `openctemio/ci` release is older than the platform's minimum CI runner release (`CI_RUNNER_MIN_VERSION`, versions.yaml `ci.min`, v0.4.0 by default): change the `include` to the line the message names |
| `401` on upload after a long scan | The 15-minute run token expired. Exchange the same job's OIDC token again with the run id (`POST /api/v1/ci/oidc/exchange` with the same `id_token` and `run_id`) for a fresh run token for the same run, then retry; the parallel per-capability jobs of `all.yml` also keep each job short |
| `REPORT_OUT_OF_SCOPE` | The report names an asset other than this project's repository |
| Every finding is "new" | The default branch was never scanned: see step 5 |
| "scan-only mode" in the log, nothing uploaded | `OPENCTEM_TENANT_ID` is not set in the job, or the pipeline runs for a fork merge request |
| Self-managed: token refused with an issuer or key error | The Issuer URL does not match `iss` (compare with the job's `CI_SERVER_URL`: port, path, trailing slash), or the API cannot reach your GitLab's keys (private address, DNS, certificate): allow it, or paste the keys in the trust. **Discovery > CI/CD > Connections**, Tokens refused before verification, names the cause and the nearest configured issuer |
| Every job refused for its audience on GitLab 15.7 to 16.0 | GitLab before 16.1 does not expand `$OPENCTEM_TENANT_ID` in `aud`: set the literal audience ([Custom audience](#custom-audience-or-gitlab-before-161)) |
| `chosen stage does not exist` when the pipeline is created | Your `stages:` list lacks `test`: add it |
| `CI_TOKEN_UNKNOWN_KEY` | The trust uses pasted keys and GitLab signed the token with another key (a rotation): paste the current `https://<your GitLab>/oauth/discovery/keys` document |

### The runner's environment

| Symptom in the job log | Cause and fix |
|---|---|
| `the upload failed and no --fail-on threshold is set` or `the platform gate is unreachable` (exit 2) | The job could not reach OpenCTEM (`OPENCTEM_API_URL`). Check that the runner reaches it; behind a proxy set `HTTPS_PROXY` and `NO_PROXY` as CI/CD variables. With `OPENCTEM_FAIL_ON` set, a job that is its own gate (`sast.yml` and the other single templates) decides on its own results while OpenCTEM is down. The local reports (GitLab security reports, SARIF) are written in every case |
| `x509: certificate signed by unknown authority` on the exchange or upload | OpenCTEM, or a TLS inspecting proxy, uses a certificate from a private CA. Set `SSL_CERT_FILE` (and `REQUESTS_CA_BUNDLE` for the sast engine) to a PEM bundle with that CA and the public roots, as CI/CD variables. Set on the group with the type **File** and the bundle as its value, one variable covers every project of the group |
| `include` fails: the remote template cannot be fetched | Your GitLab has no access to `raw.githubusercontent.com`. Copy the release's template file into the project (or a shared project) and `include: local` / `include: project` it; mirror the `ghcr.io/openctemio/ci-*` images by digest and change the `image:` lines |
| `openctem-sca` fails with `failed to download vulnerability DB` (exit 2) | trivy downloads its vulnerability database when the job runs; the runner has no internet access. Mirror `mirror.gcr.io/aquasec/trivy-db:2` (and `trivy-java-db:1` for Java) into a registry the runner reaches and set `TRIVY_DB_REPOSITORY` (and `TRIVY_JAVA_DB_REPOSITORY`) on the job, or keep a populated cache volume outside the checkout in `TRIVY_CACHE_DIR`. `openctem-sast` (the rules pack is in its image), `openctem-secrets` and `openctem-iac` work without internet |
| `mkdir /home/openctem/.cache: permission denied` (sca, iac) | The runner starts the image as another user than uid 1001 (OpenShift, a Kubernetes `runAsUser`). Set `TRIVY_CACHE_DIR` to a writable volume outside the checkout, or run the job as uid 1001 |
| `create a private output directory: ... read-only file system` | The job's root file system is read-only (Kubernetes `readOnlyRootFilesystem`). Mount an `emptyDir` at `/tmp`, or set `TMPDIR` to a writable volume outside the checkout; sca needs about 1 GB there for trivy's database |
| `no space left on device` in a tool error | The job's temporary directory or trivy's cache is full: give the job more ephemeral storage |
| `full scan (the merge base is not in the clone: fetch more history)` | The clone is too shallow for a diff-aware scan of the merge request; raise `GIT_DEPTH` on the job (`all.yml` sets `0` for `openctem-sast`). The job still scans, in full |
| `did not finish within 30m0s` (exit 2) | A very large repository: raise `--timeout` through `OPENCTEM_SCAN_ARGS`, scan a part with `--target`, and keep the job's own timeout above it |
| A job is missing from `all.yml` after you removed it, and the pipeline does not start (`needs`) | `openctem-gate` needs every scan job of the template. Use the single-job templates (`sast.yml`, ...) for a subset |

## No API keys in CI

CI jobs authenticate only with their ID token. Runner sensors (a sensor API key
stored in CI) were removed, with their keys, on upgrade. If a pipeline still
sets `API_KEY` or uses the former sensor `-ci` image, add the trust
configuration, switch to the `openctemio/ci` templates and delete the
variable.
