# CI/CD

CI for the `openctemio/openctem` monorepo (`server/` + `web/`). All workflows live
in the repository root's [`.github/workflows/`](../../../.github/workflows/);
`server/` and `web/` have none of their own. The workflow files are the source of
truth: this page describes them as of the merge-queue routing (#730, 2026-10-02).

## Workflows

Every trigger below that names `develop` names `next` too (pull request, push and
merge queue; see [The `next` integration branch](#the-next-integration-branch)),
except the CI image mirror, the S3/R2 integration test and the scheduled runs,
which stay on `develop`.

| Workflow (file) | Triggers | What it does | Gate check |
|-----------------|----------|--------------|------------|
| API CI (`api-ci.yml`) | PR / push to `develop`; merge queue | `API static checks` (one job: migration safety, SQL schema drift, security gates, OpenAPI contract, gateway routing), `API lint` (go vet, staticcheck, golangci-lint), tests against Postgres + Redis as the least-privilege app role, PostgreSQL 18 migrations, release binaries; see [Tiers](#tiers) | **API CI OK** |
| Web CI (`web-ci.yml`) | PR / push to `develop`; merge queue | `API contract` (generates the contract files; for an API change compares them with the base and reports the difference), `API contract report` (the pull request comment), `Web checks` (type-check against the generated contract, ESLint, Prettier, palette drift, separators, and the copy linter `web/scripts/check-copy.mjs` on added or changed English strings: no marketing words, "successfully", exclamation marks, em dash asides or Title Case labels, plus the UI rules v2 word budgets per key role, one sentence per hint or description, "Could not" errors, "…", no audit or "you will be asked to verify" sentences and the Vietnamese length; `web/scripts/copy-debt.json` counts the existing breaks per namespace and may only go down, `node scripts/check-copy.mjs --all` lists them and `--update-debt` lowers the file) and `Web tests` (Vitest in three parallel shards; one shard on a pull request whose changed tests are narrowed, `.github/scripts/web-test-shards.sh`); `Build` (`next build`, the tenant-bundle check and the route JavaScript budget; merge queue and push, not on a pull request) | **Web CI OK** |
| CodeQL (`codeql.yml`) | PR / push; merge queue; weekly (Mon 00:00 UTC) | One matrix over the languages: Go (built inside `server/`) and JavaScript/TypeScript (`web/`), one category per language. Go runs `security-and-quality` with `go/log-injection` replaced by `.github/codeql/go-queries/LogInjectionUnstructured.ql` (`openctem/go/log-injection`): the same sources, sinks and sanitizers, minus the key-value attributes of `log/slog` calls, which slog's text and JSON handlers escape (pinned by `server/pkg/logger/forging_test.go`); the message argument and every other logger stay checked, and `logger.SanitizeValue`, `SanitizeText` and `SanitizeError` are recognised sanitizers. PR and merge queue: only the changed language(s). Push to `develop`/`main` and weekly: both, so each branch keeps a fresh baseline per category | **CodeQL OK** |
| Web E2E (`web-e2e.yml`) | PR (with `run-e2e`, a changed suite, or the full tier) / push to `develop`; merge queue | Takes the API, web and admin images from Build images (built once per content key for the whole pipeline), then runs the Playwright suite (`web/e2e`) in 1 to 14 shards, each against its own stack (Postgres, Redis, migrations, seeded tenant). The pull request and the merge queue run only the specs the change needs (see [E2E impact selection](#e2e-impact-selection)); a push to `develop` and the nightly run (02:41 UTC) run all of them, and a failure there opens or updates the issue labelled `e2e-regression`, and the next full run that passes closes it. The merge queue runs it whenever the queued PR changed `web/`, `server/` or a shared file, so a spec made stale by a layout change fails in the queue, not on `develop`. `Merge reports and list flaky tests` is for people and never fails the gate | **E2E OK** |
| CodeQL (`codeql.yml`) | PR / push; merge queue; daily (03:00 UTC, on `develop`) | One matrix over the languages: Go (built inside `server/`) and JavaScript/TypeScript (`web/`), one category per language. Go runs `security-and-quality` with `go/log-injection` replaced by `.github/codeql/go-queries/LogInjectionUnstructured.ql` (`openctem/go/log-injection`): the same sources, sinks and sanitizers, minus the key-value attributes of `log/slog` calls, which slog's text and JSON handlers escape (pinned by `server/pkg/logger/forging_test.go`); the message argument and every other logger stay checked, and `logger.SanitizeValue`, `SanitizeText` and `SanitizeError` are recognised sanitizers. PR and push to `develop`: only the changed language(s) (`.github/scripts/codeql-languages.sh`); a language whose code did not change keeps its last analysis, which still matches that code, and query versions change only with the pinned action or `.github/codeql/` (a CI change, which selects both). Merge queue: none. Push to `main` and the daily run: both; the daily run checks out `develop` and uploads for `refs/heads/develop`, so develop's baseline is never older than a day for either language | **CodeQL OK** |
| Web E2E (`web-e2e.yml`) | PR (smoke set; more with `run-e2e` or a changed suite; all with the full tier) / push to `develop`; merge queue | Builds the API, web and admin images once, then runs the Playwright suite (`web/e2e`) in 1 to 14 shards, each against its own stack (Postgres, Redis, migrations, seeded tenant). A pull request runs the smoke set (see [E2E tiers](#e2e-tiers)); the merge queue, a push to `develop` and the nightly run (02:41 UTC) run all of them, and a failure there opens or updates the issue labelled `e2e-regression`, and the next full run that passes closes it. The merge queue runs it whenever the queued PR changed `web/`, `server/` or a shared file, so a spec made stale by a layout change fails in the queue, not on `develop`. `Merge reports and list flaky tests` is for people and never fails the gate | **E2E OK** |
| Web design gate (`web-design-gate.yml`) | PR / merge queue (the gate job when `web/` or a shared CI file changed); on demand | The pages in `web/e2e/design/manifest.ts` against the images exported from their design boards, with the design sample data from a mock API (no stack): 1440 and 390 px, light and dark; `expected: match` entries fail above their threshold (default 2% of pixels), `pending` entries report. A layout pass in Vietnamese with long and empty data fails on sideways scroll, clipped text and overlapping controls. Uploads expected, actual and diff as `design-gate` ([web/docs/ui/design-gate.md](../../../web/docs/ui/design-gate.md)) | `Design gate OK` (always reports; not required yet) |
| Web visual regression (`web-visual.yml`) | PR with the `run-visual` label; nightly on `develop`; on demand | Screenshots of the key pages (dashboard, findings, assets, scans, remediation tasks, My Work, settings) at 1440 light and dark and 390 light against `web/e2e/visual/__screenshots__` (`playwright.visual.config.ts`, 2% pixel tolerance, volatile values masked). A missing baseline is written, not failed; `workflow_dispatch` with `update` takes new baselines and uploads them as the `visual-baselines` artifact to commit. Diffs are uploaded on failure | none (not required) |
| Layout matrix (`layout-matrix.yml`) | On demand only (`workflow_dispatch`: `routes`, `console`, `widths`, `shards`) | The MVP v2 layout matrix on GitHub-hosted runners: `plan` splits the routes into up to 20 shards by route; `build-api` (the API image, `web/e2e/ci/docker-bake.hcl` target `api`) and `build-web` (`next build`, or `next build console`) run once in parallel; each shard starts the e2e stack (`web/e2e/ci/compose.yml`, `seed.sh` plus `seed-matrix.sh`, which adds the rows behind every id route, a pending AI-application confirmation and the legal pages turned on; `console.compose.yml` for the console listener) and runs `web/e2e/ci/layout-matrix.sh` (spec `75e-layout-matrix`, or the console's `layout-matrix`). Artifacts: `layout-matrix-shard-<n>` and `layout-matrix-merged` (per route `<slug>.json` with the detector totals, `<slug>/` with `w<width>.json` and screenshots); the run summary has one row per route. Read-only token, no secrets. Example: `gh workflow run layout-matrix.yml --ref next -f routes='/scans /findings' -f console=false`, then `gh run download <run-id> -n layout-matrix-merged` | none (not required) |
| Console E2E (`console-e2e.yml`) | PR into `develop`, `next` or `main`, merge queue, push to `next`; nightly on `develop`; on demand | Always starts. The suite runs when the change touches what it tests (`console` of [`scope.sh`](#change-scope-finer-than-apiweb)) or a CI file it uses, and always on the nightly run. The platform console's Playwright suite (`web/console/e2e`) against an API built in the job (no images), Postgres and Redis service containers and `next start console`: every console page at 1440 and 390 px (one h1, no sideways scroll, no console error, axe WCAG 2.2 AA, page anatomy) and the elevation flow | **Console E2E OK** (always reports, required on `develop`; fails when the suite or the change detection fails, is cancelled or runs out of time) |
| All-in-one CI (`allinone-ci.yml`) | Push to `develop`; merge queue; a PR only when it changes `.github/workflows|scripts|actions` (check "All-in-one (PR build)", not required; other PRs get `All-in-one OK` from `pr-hygiene.yml`) | Builds `openctem-server`, `openctem-web` and the all-in-one `openctem` image exactly as a release does, smoke-tests them (arch, ELF, executes) and runs the all-in-one in both gateway modes against Postgres + Redis, on the job's own service network (`job.services.postgres.network`), never the runner's: on the host network the gateway cannot bind 443 when the runner image already listens there. Nothing is pushed. Merge queue and pushes only (see [Tiers](#tiers)). | **All-in-one OK** |
| Build images (`build-images.yml`) | Called by Web E2E and All-in-one CI on push and merge-queue events (`workflow_call`); pull requests call Resolve images (`resolve-images.yml`, read-only) | Builds each CI image once per content key and returns it by digest, or reuses the one already in `ghcr.io/openctemio/ci-images` (see [Build images once](#build-images-once)) | — |
| Prune CI images (`ci-images-prune.yml`) | Daily 03:37 UTC, manual | Deletes `ci-images` versions older than 14 days, except digests an open release names | — |
| Repository Security (`repo-security.yml`) | PR / push; merge queue; weekly | Betterleaks (root `.betterleaks.toml`, `.gitleaksignore`): a PR or queued group scans only its own commits (`base..head`); a push to `develop`/`main` and the weekly run scan the full history. Customer identifiers: fixed strings from the `CUSTOMER_DENYLIST` repository secret (never committed; empty = skipped with a notice) and the live LAN range outside tests, over every tracked file, printing only file:line. Commit emails: a PR or queued group fails when one of its commits has an address from the `COMMIT_EMAIL_DENYLIST` repository secret (case-insensitive fixed strings such as a domain; never committed; empty = skipped with a notice) as author, committer or `Co-authored-by` trailer, printing only the commit and the field; outside contributors are covered by the CLA check. **Workflow Lint**: actionlint and zizmor (pinned; suppressions are per line with a reason, inline or in `.github/zizmor.yml`, never per file) over the workflows, action pins, and the self-tests of the CI scripts (change routing, CodeQL alert gate, security gate and its CODEOWNERS mirror), plus the check that `server/` and `web/` depend on no sensor module or SDK. **Dependency Review** (PR only) | **Secret Scanning**, **Workflow Lint** |
| Edition fence (`edition-fence.yml`) | PR / push; merge queue | `.github/scripts/check-edition-fence.sh` over the tracked tree, no toolchain; self-test first. Fails on a tracked file under an extension mount point, a `replace` directive in `server/go.mod`, or a restricted word in any tracked file or path (the word list comes from the `FENCE_RESTRICTED_WORDS` secret). Details: [Extensions](extensions.md). Same script as the pre-commit hook | **Edition fence** (can be made required) |
| PR hygiene (`pr-hygiene.yml`): Docs check | PR / push to `main`, `develop`; merge queue | Also in this workflow: the release-note labels job (below) and, on a PR, the `All-in-one OK` report (the build itself runs in the merge queue). **Docs check** job: `scripts/docs_check.py` (Markdown is English, has no private addresses or internal host names, relative links and anchors resolve), the RFC index check, then `scripts/check_docs_links.py` checks every `docs.openctem.io` link in code (page and `#anchor`, against a checkout of `openctemio/docs` `main`) and every `github.com/openctemio/<repo>/blob\|tree/<ref>/<path>#anchor` link (this repository from the checkout, others fetched shallowly); tests are skipped, `docs-links: ignore` skips a line. Locally: `python3 scripts/check_docs_links.py --docs ../docs --fetch-other .` | **Docs check** |
| API Security (`api-security.yml`) | PR / push (`paths:` api side, see below); weekly | One job for govulncheck + Trivy (fs) + license check; Semgrep; Snyk (only if `vars.ENABLE_SNYK == 'true'`), license check, image scan (only for a PR into `main` / weekly) | — |
| Web Security (`web-security.yml`) | PR / push (`paths:` web side, see below); weekly | One job for npm audit + Trivy (fs) + ESLint security rules; Snyk (opt-in as above), image scan (only for a PR into `main` / weekly) | — |
| API Fuzz (`api-fuzz.yml`) | Nightly (03:17 UTC), manual | 10 minutes of `FuzzStrictCTIS` (the protocol-v2 results decoder); uploads a crasher artifact on failure | — |
| API Authorization Matrix (`api-authz-matrix.yml`) | Nightly (02:11 UTC), manual | `make -C server authz-matrix`: a scratch stack (Postgres, Redis, migrations, the API from this commit), two seeded organizations, every route as every principal with own and other-organization ids, plus the role-management scenarios ([Authorization matrix suite](../architecture/authorization-matrix.md#authorization-matrix-suite)); the JSON report is an artifact (7 days) | — |
| Scheduled Run Alerts (`scheduled-alerts.yml`) | Every 3 hours (from `main`), manual | Reads the last scheduled run of every workflow that has a schedule and keeps one issue open per workflow whose run failed, or that had no scheduled run for more than twice its interval (GitHub switched the schedule off), labelled `scheduled-run-failed`; the next run that passes closes it (`.github/scripts/scheduled-alerts.sh`). A new scheduled workflow is covered without a change here. The issue names the workflow and links the run, nothing else: the repository is public and a failure may be an unfixed weakness. `web-e2e.yml` keeps its own issue and is skipped | — |
| Ingest load (`api-ingest-load.yml`) | Nightly (02:41 UTC), manual | Fresh Postgres 17, all migrations, then `TestIngestLoad` (`INGEST_LOAD=1`): 50 concurrent CI uploads × 1,000 findings through the real accept path, queue and 4 workers; an urgent report behind 500 bulk jobs; 20 uploads of the same findings to one repository. A missed target fails the job; the results table is the run summary (RFC-122 §6e) | — |
| Docker Publish (`docker-publish.yml`) | Tag `v*`, manual | Builds, smoke-tests, publishes, signs and SBOMs every image (see [Images](#images)); on a production release also the offline image bundle | — |
| Release (`release.yml`) | Tag `v*`; dispatch on a tag | GitHub Release with the release archives (via Release archives), their SBOMs, the signed `checksums-sha256.txt`, build provenance, and the image pull lines | — |
| Release archives (`release-dist.yml`) | Called by Release; PRs touching its inputs (`paths:`) | Builds the archives with `.github/scripts/release/build-dist.sh`; on a PR builds linux/amd64 only and runs `smoke-dist.sh` (versions, `-check-config` of the example settings, `systemd-analyze verify`/`security`, gateway Caddyfile, web/console health, the image kit's Dockerfiles), publishing nothing | — |
| Docs path e2e (`docs-path-e2e.yml`) | Called by Release on every tag (a gate: Create Release needs it); nightly 01:23 UTC on `develop`; PRs touching `server/deploy/**`, `server/configs/sensor-products/**`, `server/cmd/render-snippets/**` (report only); manual (`mode: release` tests a published release) | The first-day path of the public docs on two Docker-in-Docker hosts: the one-command install from the docs snippets, first administrator, organization and owner, scope, a sensor paired with the console command, approval and trust, a Web scan; publishes `first-day-<ref>.json` ([docs-path-e2e.md](docs-path-e2e.md)) | — |
| API PostgreSQL Compatibility (`api-pg-compat.yml`) | Nightly 02:17 UTC (tests `develop`), a PR that changes the workflow or the role script (`server/deploy/postgres/`), manual. No push or merge group trigger: API CI applies every migration on PostgreSQL 18 in the merge queue | The least-privilege method (roles bootstrapped by a superuser, every migration applied as the migrator, the suite run as the app role) on PostgreSQL **16 and 18**, 12 shards each (`SHARDS` in the workflow), at most 12 jobs at once; the `split` job proves every top-level test runs in exactly one shard; it fails if the server is not the major under test and if a DB test skipped. Not required (see [Supported PostgreSQL](#supported-postgresql)) | — |
| Tool Pin Freshness (`tool-pins.yml`) | Mondays 02:00 UTC (from `main`), manual | Compares the inline tool pins in `.github/tool-pins.tsv` with the newest stable releases and opens, updates or closes one issue "Tool pins to bump" (see [Tool pin freshness](#tool-pin-freshness)); `issues: write` only, no pull request | — |
| API Upgrade Test (`api-upgrade-test.yml`) | Nightly 03:30 UTC (default branch), push to `release/**`, a PR into `main`, manual (optionally from an older release) | Builds the previous release's database, loads representative rows, applies this tree's migrations and asserts the result (see [Upgrade test](#upgrade-test)). Not required; a failure on a release branch means do not merge the release PR | — |
| No AI attribution (`attribution.yml`) | PR (opened, pushed, reopened, title or body edited); merge queue | Server-side twin of the `commit-msg` hook, which only runs in clones with hooks enabled. Fails when a commit message in `base..head` (merge queue: the group range), the pull request title or its body holds AI attribution: `Generated with Claude Code`, a `Co-Authored-By` trailer naming Claude or Anthropic, `Claude-Session:` or a `claude.ai/code/session` link. One pattern in `.github/scripts/check-attribution.sh`, used by the hook and the job (self-test: `check-attribution.test.sh`, run by Workflow Lint). Read-only token, `pull_request` (not `pull_request_target`), the script comes from the base commit, text is fetched by the API into files and read by `grep` as data, never put in a shell command. Make it required with the stable job name | **No AI attribution** (not yet required) |
| Restricted wording (`restricted-wording.yml`) | PR (opened, pushed, reopened, title or body edited); merge queue | Fails when what the pull request adds matches a rule of a list kept outside the repository: the added lines of its files from the merge base to the head (lines already in the base branch are not checked), its commit messages, title, body and branch name. The rules come from the `RESTRICTED_WORDING_RULES` secret; without it (forks, Dependabot) the check is skipped with a notice, and the merge-queue run applies it. Output is file:line only. One script, `.github/scripts/check-restricted-wording.sh`, also run by the `pre-commit` and `commit-msg` hooks when the variable is set in the developer environment; self-test with made-up rules `check-restricted-wording.test.sh`, run by Workflow Lint. Read-only token, `pull_request` (not `pull_request_target`), the script comes from the base commit and no pull request code runs | **Restricted wording** (can be made required) |
| Release-note labels job of `pr-hygiene.yml` | PR (opened, pushed, reopened); same-repository PRs only | Adds the `notes:*` labels by the files and diffs the PR changes (see [Release-note labels](#release-note-labels)); not required, never fails a PR | — |
| Release Train (`release-train.yml`) | Manual (a maintainer presses Run) | Proposes the version from conventional commits, picks the newest develop commit with every required check green, builds `release/vX.Y.Z` (with one commit writing `server/deploy/VERSION` = `vX.Y.Z`), opens and queues the release PR (see [Releases](#releases)) | — |
| Release Publish (`release-publish.yml`) | A `release/v*` PR merged into `main`; manual | Tags `vX.Y.Z` (only if `main`'s tree is the release branch's and its `server/deploy/VERSION` says `vX.Y.Z`), starts Docker Publish + Release, opens the develop (trains only, no file change) and helm-charts follow-up PRs, closes the train issue | — |
| Back-merge Issues (`back-merge-issues.yml`) | Push to `develop`; manual | Closes each open "Merge vX.Y.Z back into develop (conflicts)" issue (Release Publish opens one when its back-merge conflicts) once develop contains the tag, with the evidence in a comment. No checkout, issues only | — |
| API CI `Detect API changes` step "Changelog fragments" | PR, merge queue, push (also docs-only changes) | `server/scripts/changelog.py check`: fragment format, no entry under Unreleased in `server/CHANGELOG.md`, no committed merge-conflict marker | — |
| Release Reminder (`release-reminder.yml`) | Mondays 01:00 UTC (train weeks only); manual | Opens/updates the issue "Release train vX.Y.Z" with the proposal and changelog preview | — |
| Security Gate (`security-gate.yml`) | PR (opened, pushed, reopened; labelled and retargeted through `security-gate-label.yml`); merge queue | Classifies the PR against `.github/security-paths.yml` and reviews its diff; a security-sensitive PR passes only with the `security-ack` label and no open HIGH (see [Security gate](#security-gate)). The gate's unit tests and the CODEOWNERS mirror run in **Workflow Lint** (they run PR code; the gate job never does) | **security-gate** |
| Web E2E Label (`web-e2e-label.yml`) | PR (`run-e2e` or `ci:full` added) | Cancels the pull request's Web E2E run when it started before the label, and re-runs it, so the suite reads the new label. No other label starts anything | none |
| Security Gate Label (`security-gate-label.yml`) | PR (`security-ack` added or removed, retargeted) | Re-runs the head's `security-gate` run, which the pinned gate workflow does not start on labels; decides nothing itself | |
| Security Ack Command (`security-ack-command.yml`) | `issue_comment` on a PR (runs from the default branch) | `/security-ack` or `/security-unack` by a listed acker adds or removes the `security-ack` label and reacts +1 or -1; a second job re-runs the head's gate run (see [Acknowledging by comment](#acknowledging-by-comment)) | |
| CLA (`cla.yml`) | PR to any branch (opened, pushed, reopened); a PR comment that signs or says `recheck`; merge queue (passes) | Checks that every commit author has accepted the [Contributor License Agreement](../../../CONTRIBUTING.md#contributor-license-agreement); records new signatures in the private `openctemio/cla-signatures`. Runs in the base context and never checks out pull request code. In the merge queue it passes at once, so it can be required on pull requests. **CLA scope test** (`cla-test.yml`, when the workflow changes) tests who must sign against recorded commit lists | **cla** |
| Release Tooling (`release-tooling.yml`) | PR / push touching `versions.yaml`, the release scripts or a versioned default | **Release scripts** (shellcheck + shell tests) and **Version consistency** (`sync-versions.sh --check`; on `release/vX.Y.Z` and on `main` right after it merges, `--release vX.Y.Z`: `server/deploy/VERSION` must be that version) | — |
| CI image mirror (`ci-image-mirror.yml`) | Push to `develop` changing the list or the scripts; daily (04:23 UTC); manual | Copies the third-party images CI pulls, and the digest-pinned base images of the sensor's Dockerfiles, to `ghcr.io/openctemio/mirror` (see [CI image mirror](#ci-image-mirror)) | — |

Scheduled runs use the default branch's (`main`'s) copy of each workflow file. The nightly test workflows (fuzz, authorization matrix, ingest load, PostgreSQL compatibility, upgrade test, visual regression, Console E2E, tool pins) and the daily CodeQL run check out `develop` on a schedule (`ref: ${{ github.event_name == 'schedule' && 'develop' || '' }}`), because changes land there first; a change to that line takes effect once it reaches `main` with a release. The weekly security scans upload results for `main` and keep scanning it.

### Required checks

Branch protection on `main` and `develop` requires these eight checks, and `develop` also
`Console E2E OK` (`main` follows once it carries that workflow).
Merges go through the GitHub merge queue (see [Merge queue](#merge-queue)); the
strict "branch must be up to date" rule is off, because the queue itself tests
each PR on top of the current base:

- `API CI OK`
- `Web CI OK`
- `E2E OK`
- `CodeQL OK`
- `All-in-one OK`
- `Secret Scanning`
- `Workflow Lint`
- `security-gate`

`E2E OK` is required because the queue is the only place where a PR's specs
meet every layout change merged before it: a spec a PR never touched can go
stale against another PR's page change, and without the check that PR still
merged and turned `develop` red.

The `… OK` checks are aggregator jobs (`if: always()`): they pass when every
job they depend on passed **or was skipped**, and fail when any failed or was
cancelled. The other jobs are not required individually; they reach the merge
through their aggregator. API Security and Web Security are not required.

Code-scanning result checks (CodeQL, Semgrep, Trivy alerts) are separate from
these workflow gates.

### Security gate

One human maintainer reviews every change, and most pull requests are opened by
automation under that maintainer's account, so GitHub's "required approvals"
cannot work (an author cannot approve their own pull request). The
`security-gate` check replaces them for the changes where a second look matters
most, and stays out of the way for everything else.

**What counts as security-sensitive.** A pull request that changes a file
matched by [`.github/security-paths.yml`](../../../.github/security-paths.yml):
authentication, sessions and authorization gates (middleware, auth routes and
handlers, the permission model), organization sign-in (SSO, SAML, SCIM,
linked accounts, proved domains and the web callbacks), tenant isolation and data scope (and the
`tenantsql`/`getbyid`/`routeperm` guards), encryption, keys and signatures, the
sensor protocol (transports, mTLS, ALPN routing in the gateway, pairing), the
scope gate, web session/CSRF/proxy/header code, upload and download handlers,
the SSRF guard (`pkg/httpsec`), CI workflows and release scripts, Dockerfiles and
deployment defaults. Tests and the `tenantsql` table list count only when the
change removes lines (adding a test strengthens a guard, removing one weakens
it). A pull request is also sensitive when its added lines hit a content rule:
a migration that changes row-level security, database grants or role
permissions, or a security default in `server/internal/config/config.go`.
`.github/CODEOWNERS` mirrors the list (a generated block; the self-test fails
when they differ). Measured on the 150 pull requests merged before the gate
existed: about 40% would have been sensitive, in a period dominated by scope,
signer and sensor-protocol work.

**What the gate does** (`.github/scripts/security_gate.py`, Python standard
library only):

1. Reads the pull request's changed files through the API and classifies them.
   A non-sensitive pull request passes at once, with no comment.
2. Reviews the added lines with high-precision rules. HIGH (blocks): TLS
   verification disabled, JWT parsed unverified, `pull_request_target`,
   `write-all` tokens, an action not pinned to a SHA, event text interpolated
   into a workflow, raw HTML sinks or `eval` in the web app, row-level security
   disabled or grants to `PUBLIC` in a migration. MEDIUM (reported): outbound
   HTTP outside `pkg/httpsec`, raw client-IP headers, `os/exec` in the API,
   SQL built with `Sprintf`, wildcard CORS, privileged containers.
3. Lists new code-scanning alerts: open on the pull request's analysis
   (CodeQL, Semgrep, Trivy) and not open on the base branch. A new **high or
   critical** alert blocks. It also lists the results of the security checks on
   the head commit (govulncheck, Semgrep, Trivy, npm audit, secret scanning,
   golangci-lint with gosec).
4. Labels the pull request `security-sensitive` and posts one comment (updated
   in place) with the reasons, the findings and what is needed.
5. Passes when the pull request carries `security-ack` added by a user listed
   under `ackers` in the path list, and no HIGH finding or new high/critical
   alert is open.

**Acknowledging (the maintainer's one click).** Read the gate comment and the
diff of the listed files, then add the **`security-ack`** label. The gate
runs again and turns green; queue the pull request as usual. The pinned gate
workflow (see "Pinning the required check" below) starts only on opened,
pushed and reopened, so the small `security-gate-label.yml` workflow re-runs
the head's gate run when `security-ack` is added or removed or the pull request
is retargeted: it waits for that run to finish and calls the re-run API (a
re-run keeps the run's event and pinned workflow version, and the gate reads
the labels again). It decides nothing: a missing re-run leaves the check red
(re-run it by hand; fork pull requests always need that, their token is
read-only), an extra one evaluates the same records again. In the merge queue
the gate runs again (`merge_group`), finds the pull request from the queue
branch name and reads its labels, the push log and code-scanning alerts
through the API; nothing depends on a run started by the label.

- The ack covers the commit it was added on, and later commits that leave the
  security-sensitive lines alone. The gate never stores or reads a decision in
  its own comment (any workflow on any branch of the repository writes as the same
  `github-actions[bot]`, so a comment of the bot proves nothing). It reads only
  records GitHub writes itself:
  1. the newest `labeled` issue event for `security-ack`: who added it and
     when (the actor must be listed under `ackers`). When the actor is the
     Actions bot (the label came from the comment command, below), the record
     is instead the newest `/security-ack` comment whose author is listed under
     `ackers` (GitHub sets a comment's author; a workflow token cannot write as
     another user), which must be unedited, posted no later than the label and
     at most ten minutes before it, and not followed by an acker's
     `/security-unack`; its time then plays the label's part in 2 and in the
     settle and carry rules below;
  2. the commit it was added on: the tip of the pull request's head branch at
     the label's time, from the branch's push log (`GET
     /repos/{head repository}/activity`, every push, force push, creation and
     deletion of the branch with GitHub's own timestamp and new tip). Commit
     author and committer dates are never read (the pusher writes them), and
     neither are workflow runs or check suites (a pull request's workflows
     decide which runs exist, and a workflow token can create check suites).
     A pull request or its workflows can add to the push log only by really
     moving the branch, which the log then records. If the branch moved 60
     seconds or less before the label, the page the acker read may still have
     shown the previous head: the gate cannot tell and fails closed (add the
     label again). The whole log is read and ordered by time; a log longer
     than 3000 entries, an API error or no entry before the label fails
     closed. The gate comment shows this commit next to the current head, so
     the acker can confirm what the label covers.
  The issue-event list must be complete: its newest `security-ack` event must
  be the `labeled` one (the label is on the pull request), and a list of 3000
  events or more fails the check, since it may be cut off.
  On the label event itself, or when that commit is still the head, the ack
  stands. Otherwise the ack is carried over from an older commit, and the gate
  fetches both commits (history and trees; blobs on demand) and recomputes
  from git a digest of the security-sensitive lines of each, against the
  current base: every added and removed line (no context, no line numbers) of
  each file that makes the pull request sensitive, from the diff against the
  merge base. Equal digests keep the ack, so merging the base branch in,
  rebasing, or pushing changes to other files keeps it, while changing a
  sensitive line, adding a sensitive file or resolving a conflict inside one
  drops it. In the merge queue an ack that no longer covers the head blocks
  the group (nothing is written there).
- No carried-over ack, whatever the digest, when:
  - the pull request changes `.github/workflows/**`, `.github/actions/**`,
    `.github/security-paths.yml` or `.github/scripts/security_gate.py` (on
    `pull_request` events GitHub runs the pull request's own workflow files,
    which could act on the pull request): the ack covers only the exact commit
    it was added on, and a head that is that commit plus clean merges of the
    base branch and nothing else (`only_base_merges`: the acknowledged commit
    is an ancestor, merging the newest base into it has no conflict, and the
    head's whole tree equals that merge's tree). Any other push, a conflict
    resolved by hand, a rebase or a force-push needs a new ack. Its own workflows cannot
    move the acknowledged commit: they decide which runs exist, but the push
    log, not a run, names that commit. Until a ruleset requires the gate
    workflow (below; read from GitHub's rules API for the base branch) the
    gate comment says that the pull request's own workflow files decide what
    the check runs (they could replace the gate outright, so failing closed
    there would add no protection and would only block every workflow change
    in the merge queue);
  - the base branch changed after the label (a `base_ref_changed` issue event
    after the `labeled` one, also without new commits: a retargeted stacked
    pull request now carries its parent's changes);
  - the push log cannot name the commit (see above): the gate cannot tell
    which commit was acknowledged.
- Migration renumbering keeps the ack: a migration counts in the digest by its
  name without the version number, in version order, so giving a pull
  request's migrations new versions (same names, same order, same content)
  changes nothing, while editing or reordering them does. Versions only have
  to be unique (RFC-130), and whether a migration depends on one `develop`
  added meanwhile is proved by the migration order check of
  `Migrations (PostgreSQL 18)`, not by the gate.
- Renaming a security-sensitive file after the ack always needs a new ack,
  even when its content is unchanged: the digest is computed from git without
  rename detection, so a rename reads as one file removed and another added.
  (Only a migration's version prefix is exempt, as above.)
- Base merges that change the diff keep the ack too. When `develop` changed
  the same sensitive file, the pull request's own `+`/`-` lines can shift (a
  removed line now reads differently, a hunk merged into `develop` by a stacked
  parent disappears) and the digest differs although nobody touched the
  change. Then the gate keeps the ack only if the acknowledged commit is an
  ancestor of the new head (a rebase or force-push is acked again) and every
  sensitive file of the pull request is the same blob in the new head as in a
  clean `git merge-tree` of the acknowledged commit with the newest `develop`
  commit the new head contains (migrations matched by name and order). A
  sensitive change in any non-merge commit, or a conflict resolved inside a
  sensitive file of a merge commit, fails this; plain files may change freely.
  Every git or API error counts as "not covered" and removes the ack.
- A HIGH diff finding is resolved by changing the line, or, for a reviewed false
  positive, by a comment on the same line:
  `security-review: allow <RULE-ID> <reason>` (visible in the diff and in git
  history). A code-scanning alert is resolved by fixing it or dismissing it in
  the alert, which GitHub audits.
- Release pull requests (`release/vX.Y.Z` into `main`) are judged only on what
  the release branch adds on top of `develop`, whose commits already passed the
  gate.
- Sync pull requests into `next` (any same-repository pull request whose base
  is in `SYNC_BRANCHES`, set in `security-gate.yml`) are judged only on the
  files that differ from git's clean merge of `develop` into `next`, so the
  daily develop -> next sync does not ask for a second ack of what was acked on
  `develop`. The gate computes the merge itself from the fetched commits, never
  from a label or the branch name: `side` = merge-base(head, base) (where the
  pull request starts on `next`), `integ` = merge-base(head, `develop`'s tip)
  (the newest `develop` commit the head contains), `merged` =
  `git merge-tree side integ`. A file whose blob in the head equals its blob in
  `merged` is not judged again: it is `develop`'s acked content combined with
  `next`'s acked content by a clean merge, the same rule that keeps an ack
  over a base merge (above). Judged as usual: a conflict resolved by hand, an
  edit hidden in the merge commit or made in a later commit, a `next` change
  the merge dropped (for example a file taken whole from `develop`), and
  anything from a branch that is not on `develop`. A pull request that merges
  nothing new from `develop`, a fork, and any git or API error get every file
  judged. The gate script runs from the base commit, so the rule applies on
  `next` from the first sync that carries this version of
  `.github/scripts/security_gate.py`; that first sync is acked in full.
- Automation working under the maintainer's account must never add
  `security-ack`: the label is the maintainer's own decision. GitHub cannot
  tell such automation from the maintainer while they share an account; once
  automation moves to its own account or GitHub App, the `ackers` list enforces
  this by itself.

**Safety of the workflow.** It runs on `pull_request` and `merge_group` only (no
`pull_request_target`). The gate script and the path list are checked out from
the **base** commit, so a pull request cannot loosen the rules it is judged by,
and no code from the pull request runs in the gate job (the diff is read as
data). Fork pull requests get a read-only token: the verdict is in the check and
the job summary, and the label and comment are skipped. The gate fails closed
on any API or git error and on a merge-queue branch it cannot parse. The API
lists at most 3000 changed files, so a pull request of 3000 files or more (a
release branch far ahead of `main`) is diffed with git instead: the gate fetches
the base and head commits into its base checkout, never checks them out or runs
anything from them, and evaluates the same rules and ack digest on that list. 

**Pinning the required check to the real workflow.** Branch protection requires
a check *named* `security-gate` from the GitHub Actions app. On `pull_request`
events GitHub runs the workflow files of the pull request itself, so a pull
request can rewrite `security-gate.yml` (or add any workflow with a job named
`security-gate`) and report a green check under that name. The gate script
cannot defend against this; GitHub can. An organization ruleset rule
**Require workflows to pass before merging** runs
`.github/workflows/security-gate.yml` from a fixed branch of this repository
for every pull request into `develop` and `main`, whatever the pull request
changes, and only that run satisfies the rule. Owner setup (organization
owner; rulesets with required workflows are organization-level only):

1. Wait until this hardened gate is on `develop` (the ruleset runs
   `develop`'s copy of the workflow).
2. Organization **Settings > Repository > Rulesets > New branch ruleset**:
   name `security-gate required workflow`, enforcement **Active**, bypass
   list **Repository admin** (the emergency override below), target
   repositories `openctem`, target branches `develop` and `main`.
3. Enable **Require workflows to pass before merging**, add workflow
   repository `openctemio/openctem`, path `.github/workflows/security-gate.yml`,
   ref `refs/heads/develop`. Save.

   The same through the API:

   ```sh
   gh api -X POST orgs/openctemio/rulesets --input - <<'JSON'
   {"name": "security-gate required workflow", "target": "branch", "enforcement": "active",
    "conditions": {"ref_name": {"include": ["refs/heads/develop", "refs/heads/main"], "exclude": []},
                   "repository_name": {"include": ["openctem"], "exclude": []}},
    "bypass_actors": [{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}],
    "rules": [{"type": "workflows", "parameters": {"do_not_enforce_on_create": false,
      "workflows": [{"repository_id": 1150018630, "path": ".github/workflows/security-gate.yml",
                     "ref": "refs/heads/develop"}]}}]}
   JSON
   ```
4. Open a throwaway pull request that changes nothing sensitive and check
   that the ruleset run appears and passes, also in the merge queue; on a
   sensitive one, check that adding `security-ack` re-runs the check
   (`Security Gate Label`) and that it turns green
   (`merge_group` is in the workflow's triggers, which the ruleset needs).
5. Then remove `security-gate` from the required status checks of `develop`
   and `main` in branch protection: the name-only requirement adds nothing once
   the workflow is required. Keep `security-gate-label.yml`: the pinned run
   never starts on a label, so without it an ack only takes effect on the next
   push or a manual re-run.

Until the ruleset exists, a pull request that edits `security-gate.yml` is the
residual risk: it is `ci-release` sensitive, needs the ack on its exact head
commit, and the reviewer must read the workflow change before acking.

**Emergency override.** An administrator can merge a pull request whose gate is
red with **Merge without waiting for requirements (bypass rules)** (or by
removing the check from branch protection for the incident). GitHub records the
bypass in the organization audit log. Afterwards add `security-ack` to the merged
pull request, or open a follow-up issue that explains the bypass, so every
security-sensitive change carries a visible decision.

**Changing the list.** Edit `.github/security-paths.yml`, then run
`python3 .github/scripts/security_gate.py codeowners --write`, and
`python3 .github/scripts/security_gate_test.py` (the tests also fail when a
pattern matches no tracked file). The change itself is security-sensitive; it
takes effect for pull requests opened against the base after it merges.

### Path filtering

One rule set, in [`.github/scripts/changed.sh`](../../../.github/scripts/changed.sh),
decides the outputs `api` and `web` for every workflow (`docs` is informational):

| Changed path | api | web |
|--------------|-----|-----|
| Documentation: `*.md` anywhere, `server/docs/**`, `.claude/**`, `web/.claude/**` | | |
| `server/**` | ✓ | |
| `web/**` | | ✓ |
| Shared: root `Makefile`, `go.work*`, `.github/**`, `deploy/**` | ✓ | ✓ |
| Anything else (`.githooks/`) | | |

Two more outputs choose the tier (see [Tiers](#tiers)):

| Output | True when |
|--------|-----------|
| `migrations` | the change touches `server/migrations/` or `server/deploy/postgres/` |
| `full` | every event except `pull_request`; on a PR, when it has the `ci:full` label or changes a CI definition (`.github/workflows/`, `.github/scripts/`, `.github/actions/`) |

The label is read live through the API, so adding `ci:full` and re-running the
jobs is enough; a re-run otherwise sees the labels of the original event.

Documentation is matched first (Markdown anywhere, which includes the changelog
fragments in `server/changelog.d/`, all of `server/docs/`, `docs/`, and the agent
notes under `.claude/`), so an RFC, a changelog fragment or a README
never starts the Go or web suites, also in the merge queue. A docs-only PR runs
Docs check, Secret Scanning, Workflow Lint, the security gate and API CI's
`changes` job (which also runs the changelog check), and the `… OK`
aggregators pass. One exception: `server/docs/configuration/environment-variables.md`
is generated and compared by a Go test (`TestEnvDocsUpToDate`), so it counts as
API code. Tests: `.github/scripts/changed.test.sh` (run by Workflow Lint).

The diff range depends on the event:

| Event | Range |
|-------|-------|
| `pull_request` | the PR against its base (`origin/<base>...HEAD`) |
| `push` | `before..HEAD` |
| `merge_group` | `merge_group.base_sha..head_sha`, exactly the queued PR |
| schedule, manual dispatch, tag, a branch's first push, missing SHAs | everything runs |

How each workflow uses the outputs:

| Workflow | Scoping |
|----------|---------|
| API CI | always starts; real jobs run when `api` (which ones: [Tiers](#tiers)) |
| Web CI | always starts; `API contract` runs when `api` or `web`; `Web checks` when `web`, or when an API change changed the generated contract |
| CodeQL | Go when `api`, JS/TS when `web` (PR and push to `develop`); nothing in the merge queue; both on push to `main` and daily (on `develop`) |
| All-in-one CI | always starts; builds when `api` or `web` (both images are built from the whole component directory) and `full` |
| Repository Security | always runs (secret scan diff-scoped on PR and merge queue) |
| API Security | `on.paths`: `server/**` + shared files, minus `**/*.md` and `server/docs/**`. Does not start at all for a web-only or docs-only change |
| Web Security | `on.paths`: `web/**` + shared files, minus `**/*.md`. Does not start at all for an API-only or docs-only change |

#### Change scope (finer than api/web)

[`.github/scripts/scope.sh`](../../../.github/scripts/scope.sh) runs next to
`changed.sh` in the `changes` job of API CI, Web CI, Web E2E, All-in-one CI and
CodeQL (Console E2E uses it alone), over the same range (pull request **and** merge queue). It only narrows:
a job runs when `changed.sh` selected its side **and** the part of that side it
needs changed. When in doubt (schedule, dispatch, missing SHAs) every output is
true.

| Output | Part | Who needs it |
|--------|------|--------------|
| `api_code` | `server/**` except docs, plus the shared build files (`Makefile`, `go.work*`, `deploy/**`) | API CI, All-in-one image, CodeQL Go, Web E2E |
| `web_app` | `web/**` except `web/e2e/**` and the catalogs; unit tests, config and the lockfile count | Web tests, Next build, All-in-one image, CodeQL JS/TS, Web E2E |
| `web_e2e` | `web/e2e/**` (specs, fixtures, helpers) | Web checks (tsc and ESLint cover it), Web E2E |
| `web_i18n` / `i18n_en` | `web/src/lib/i18n/dictionaries/<lang>/*.json` / an English one | Web checks; non-English only: `Web i18n tests` (the catalog tests in `src/lib/i18n` plus every test that reads a catalog by path, about 50 files, about a minute); English: the whole Web tests suite and Web E2E (unit tests and specs find elements by English text) |
| `console` | `web/console/**` with its Playwright config, `web/e2e/helpers/**`, `web/src/**` without the pages and features the console does not import (read from its imports), what its build reads (`web/package*.json`, `web/tsconfig.json`, fonts), `Makefile`, `go.work*`; not unit tests. The feature list is read from the console's direct imports only; a feature reached through another shared file is left to the nightly run. A server change is not in it either | Console E2E |
| `ci_self` | a file under `.github/` the calling workflow reaches: its own file, scripts, composite actions (`.github/actions/<name>`), called workflows (`./.github/workflows/<file>`) and data files (`quarantine.yml`), followed transitively by name | that workflow, in full |

What a single-kind change runs (pull request and merge queue):

| Change | Runs | Skips (aggregators pass) |
|--------|------|--------------------------|
| `web/e2e/**` only | Web checks, Web E2E | Web tests, Next build, All-in-one image, CodeQL, API CI |
| non-English catalogs only | Web checks, Web i18n tests | Web tests (3 shards), Web E2E, All-in-one image, CodeQL |
| English catalogs only | Web checks, Web tests, Web E2E | All-in-one image, CodeQL |
| one workflow or script | the workflows that reach it, Workflow Lint and the script self-tests | every other workflow's jobs |
| docs, changelog fragments | Docs check, changelog check, secret scan | everything else (unchanged) |

Web E2E still builds its images for an e2e-only change until the images are
shared by content key (then the develop-built images are reused).
`vitest related` is not used for catalogs: `dictionaries/index.ts` (and the
test setup) imports every catalog, so the module graph relates nearly every UI test to any one
catalog (measured: one `vi` catalog pulled in the bulk of the suite). Tests:
`.github/scripts/scope.test.sh` (run by Workflow Lint).

Workflows that carry a required check never use `on.<event>.paths`: a workflow
skipped that way leaves its required checks *Pending* forever. They always start,
and a job skipped by `if:` reports success to its aggregator. API Security and
Web Security carry no required check, so they can use `on.paths`. If you change
the shared list, change it in `changed.sh` and in both of those `paths:` lists.

A newer push to a PR cancels that PR's older run in every workflow
(`cancel-in-progress` only for `pull_request`); merge-queue runs, branch pushes,
tags and scheduled runs are never cancelled.

### Merge queue

1. A PR runs CI as usual (`pull_request`). When it is green and approved,
   **Merge when ready** adds it to the queue.
2. The queue creates `gh-readonly-queue/<base>/pr-<n>-<sha>`: the base (or the
   group ahead of it in the queue) plus this PR, and fires `merge_group`
   (`checks_requested`).
3. API CI, Web CI, All-in-one CI and Repository Security run the full tier (see
   [Tiers](#tiers)) on that ref; CodeQL only reports `CodeQL OK`. `changed.sh`
   diffs `base_sha..head_sha`, so a queued web-only PR runs only web jobs, as it
   did on the PR.
4. Every required check reports on every queue ref: the five `… OK`
   aggregators run with `if: always()` and pass when their jobs were skipped;
   Secret Scanning and Workflow Lint are unconditional jobs. Nothing stays Pending.
5. When all of them pass, the queue fast-forwards the base branch to the commit it
   tested, and the `push` run (path-scoped, plus CodeQL)
   refreshes the branch's baseline. On `develop`, API CI, Web CI, All-in-one CI
   and Web E2E first ask `.github/scripts/queue-verified.sh` whether the merge queue
   already passed this workflow on this exact commit (a `merge_group` run, same
   workflow file, same SHA, conclusion success; only GitHub creates such runs).
   If so they skip their test jobs: the queue ran the same workflow file on the
   same tree. The push still keeps develop's caches current (`Go cache
   (develop)` fills the Go cache when there is none for the current `go.sum`;
   Web E2E still builds its images, which writes the layer cache). Web CI skips
   `Web checks` and `Web tests` on such a push but still runs `API contract`
   and `Build`: the tenant-bundle check (the tenant image holds no console
   route) runs only in `Build`, which also keeps develop's Next.js cache
   current; `Web CI OK` then requires `Build` instead of the two skipped jobs.
   Any doubt (no such run, an API error) runs the workflow in full. CodeQL and
   the security scans always run on push, unless the tree was verified (see
   [Reusing a verified tree](#reusing-a-verified-tree)).
6. A failure removes the PR from the queue; the groups behind it are rebuilt.
   The failed job first cancels the group's other runs (see
   [Fail fast](#fail-fast)).

### Fail fast

A failed job stops the work that can no longer change the outcome, so a doomed
change does not hold runners from the shared pool.

- Every job behind `API CI OK`, `Web CI OK`, `E2E OK` and `All-in-one OK` ends
  with `.github/actions/fail-fast` under `if: failure()`. It runs
  `.github/scripts/fail-fast.sh` after the job's own clean-up and report steps.
  The exception is `API lint`: it runs the pull request's code and rarely fails
  in the queue, so it holds read rights only and cancels nothing.
- **Merge queue** (`merge_group`): one failed required job means the group will
  be ejected, so the step cancels every OTHER unfinished `merge_group` run of the
  same merge-group head commit (API CI, Web CI, Web E2E, All-in-one CI, CodeQL,
  Repository Security, ...). Runs of any other commit or event are never touched
  (the list is filtered by `head_sha` and `event`).
- **Its own run is never cancelled**, on any event: the failing job is still
  running the step, and cancelling the run would turn its conclusion from
  `failure` into `cancelled`. The failure would then show only in annotations,
  and the queue tooling, which tells a real failure from a lost runner by the
  failed job, would re-queue a broken group. The other runs' gates fail right
  after their cancel, so the queue still ejects the group quickly.
- **Pull request, push and schedule**: nothing is cancelled. On a pull request
  every workflow runs to the end, so a lint failure and a test failure show
  separately and the failed job keeps its `failure` conclusion.
- The test matrices (`Tests (Postgres + Redis)`, `Web tests`, the Playwright
  shards) use `strategy.fail-fast: true`:
  the first failing shard cancels its siblings. The Playwright shards are the
  exception on a push and the nightly run (`fail-fast: false`): every shard
  finishes so one run reports the whole suite. A cancelled
  Playwright shard still uploads its blob report (`if: always()`).
- `Build e2e images` failing skips the Playwright shards (they need it).
- The `… OK` gates run with `if: always()`, so they still run after a cancel
  and fail on any `failure` or `cancelled` result: the queue sees the failure
  within a minute or two of the first failed job instead of after the slowest
  shard.
- The step never makes a job fail further: an API error (409 already cancelled,
  403 read-only token) is a warning. The jobs that carry it hold
  `actions: write` (cancel a run) next to their read permissions; every
  checkout keeps `persist-credentials: false`, so the token is not written to
  disk for the code under test.

Saving: a failed queue group of an `server/` + `web/` change starts about 50 jobs
(see [Tiers](#tiers)). Before, every one of them ran to its end (race shards
10-15 minutes, Playwright 6-8 minutes after a 3-11 minute image build, the
image smoke test). Now the rest stop about a minute after the first failure;
a failure in static checks or an early shard frees most of those runner
minutes, typically more than half of the group's total.

### Job timeouts

Every job sets `timeout-minutes`, about two to three times its measured p90
duration (October 2026), so a hung job frees its runner, and in the merge queue
its group, instead of holding both for GitHub's default of 360 minutes. Examples:
change detection and `… OK` gates 5, API static checks and API lint 45, Go test shards 40
(at least the `go test -timeout` of their slowest package), Web tests 25, CodeQL
analysis 35, image builds 30 to 60. `.github/scripts/check-job-timeouts.sh`
(run by `Workflow Lint`, with its self-test) fails when a job has none; a job
that calls a reusable workflow cannot set one and is exempt.

### Reusing a verified tree

**Area mode (API CI, Web CI, Web E2E).** The tree of the whole repository
rarely repeats in the queue, because other PRs land next to a group. These three
workflows therefore compare only the part they test: the git object ids of
`TREE_PATHS` (API CI: `api`, `Makefile`, `go.work`, `go.work.sum`, `.github`,
`deploy`; Web CI and Web E2E add `web` and also keep `api`, because the contract
they generate and the image they build come from it). A candidate is the first
parent chain from `merge_group.base_sha` (the queue entry just ahead of the
group, or develop's head) and develop's recent commits, whose area id equals
ours. Only the workflow's own aggregator (`API CI OK`, `Web CI OK`, `E2E OK`)
has to have passed on it, and its record is `openctem-tested-area <workflow> <id>`.
Records are written only by a **full-tier** run, so a pull request run (the
fast tier, which no longer runs the Postgres suite) is never reusable; a
`ci:full` PR is. The jobs a pull request never runs are named in `TREE_RAN`
(API CI: `Release Binaries`; Web CI: `Build`; All-in-one CI: the image build,
whose required check on a pull request is only a stub): a commit counts as
verified only when they really ran and passed there. So a PR that adds only a `web/` change queued behind an `server/`
change skips API CI, and the reverse. Workflows with no area (`CodeQL OK`,
`All-in-one OK`, secret scanning) keep the whole-tree rule below. Self-tests:
`bash .github/scripts/tree-verified.test.sh` and
`bash .github/scripts/go-affected.test.sh` (run by Repo Security).

Expected effect, measured over 24 hours before this change: 73 merges caused
about 1000 `merge_group` runs (117 cancelled rebuilds) on top of about 1000 PR
runs, and whole-tree reuse hit 6 of 19. In a sample of the last 22 successful API CI runs
with work, a PR run used about 4860 runner-seconds, of which 3700 (76%) were the
Postgres shards; a queue run used about 7400, of which 6200 were the shards. The
Postgres shards were the largest job group of a PR run; they now run once per PR (in the queue) instead of once on
the PR and again for every queue rebuild, so an API PR run drops to about 1200
runner-seconds plus the unit job (estimate; compare after merging). A merge queue build width of 2 (the
`max_entries_to_build` setting of the merge queue ruleset) is recommended with
this change: a wider queue rebuilds more entries per failure; an owner setting.

A PR that was green runs its checks again in the queue, on the same bytes
whenever the base did not move in between. In `merge_group` and on a push,
`.github/scripts/tree-verified.sh` (a step of every workflow's change-detection
job) asks whether the tree of the commit under test, `git rev-parse <sha>^{tree}`,
already passed. If so the heavy jobs are skipped and every aggregator reports
success with `tree <hash> already verified at <sha> (<run url>)`: `API CI OK`,
`Web CI OK`, `All-in-one OK`, `E2E OK`, and `Secret Scanning` and `Workflow Lint`
(skipped jobs, which a required check counts as success). `CodeQL OK` already
analyses nothing in the queue; a push to `develop` analyses the changed
languages and the daily run both, which keeps develop's baseline current. The `security-gate` workflow always
runs; rulesets are unchanged.

A candidate commit matches when all of these hold:

- its tree equals ours. Candidates are the head of the PR named by the queue
  branch `gh-readonly-queue/<base>/pr-<n>-<sha>`, and the last 30 first-parent
  commits of `develop`, `main` and the queue's base whose own tree equals ours
  (an earlier queue or push run);
- every required check (`API CI OK`, `Web CI OK`, `CodeQL OK`, `E2E OK`,
  `All-in-one OK`, `Secret Scanning`, `Workflow Lint`) has a check run of the
  **github-actions app** on the candidate, and every latest run of that name
  completed as success, skipped or neutral;
- every run records the tree it checked out, and all records equal ours. Each
  workflow prints an annotation `openctem-tested-tree <tree>` for the commit it
  checked out; on a PR run that is GitHub's merge of the PR into its base
  (`refs/pull/<n>/merge`), whose tree the checks are bound to. At least one
  record must exist, so a run from before this change never matches.

Any difference, a missing check, a failing or running check, an API error or an
unparsable queue branch runs the normal tier. Only one PR can match a group: a
group of two PRs has the tree of both, which equals a single PR's tested tree
only when the other adds nothing.

Threat model: identical tree means identical code, so a skipped test would have
run on the same bytes that already passed. Only check runs and annotations of the
github-actions app are read, so a status or check run posted by another
integration or token cannot vouch for a commit. Fork PRs never enter the queue
(they need a maintainer to queue a branch of this repository, and their own runs
get no write token). A change to the script, the workflows or the pins is in
`.github/` and goes through the security gate like any CI change; the merge ref
of that PR runs the new code, so the PR that changes this script is itself
tested with its own rules. The PR tier does not run the race detector or build
the images, so a tree that was only green on the PR skips those in the queue:
put `ci:full` on a PR when it should run the full tier on the PR itself, so
the reuse covers the full set.

#### Acknowledging by comment

A listed acker can reply `/security-ack` (or `/security-unack` to take it back)
on the pull request, from the GitHub mobile app or an e-mail reply. The first
line of the comment must be exactly the command. `security-ack-command.yml`
(`issue_comment`) then adds or removes the `security-ack` label and reacts with
a thumbs up (ack) or thumbs down (unack) to the comment. Anyone else's command
is ignored without a reaction.

- **Identity.** `issue_comment` workflows run from the default branch with no
  pull request code. The script re-reads the comment through the API (author,
  text, never edited) and checks the author against `ackers` from the
  checked-out default branch. The label written with the workflow token shows
  the Actions bot as its actor, so the gate does not trust that label by
  itself: it counts it only with the acker's own `/security-ack` comment just
  before it (see "Acknowledging", record 1), and applies the same settle and
  carry rules as for a label added by hand. A label added by any other
  workflow, or long after the comment, is no ack. `/security-unack` removes the
  label, and a later label needs a new `/security-ack`.
- **Permissions.** The command job has `issues: write` and `pull-requests:
  write` (plus `contents: read` for a sparse checkout of two files); the
  re-run job (a label added with `GITHUB_TOKEN` starts no workflow, so the
  gate's run is re-run explicitly) has `actions: write` and
  `pull-requests: read`. Fork pull requests get the label and the reaction;
  the re-run is skipped for them (re-run the check by hand).
- **Availability.** The workflow file and the script must be on the default
  branch (`main`), so it takes effect with the first release that contains
  them. The label click keeps working throughout.
- **Check-run "Acknowledge" button: not used.** A check run created through the
  Checks API can carry up to three `actions` buttons; a click sends a
  `check_run` event with action `requested_action` to the GitHub App that
  created the run. The `security-gate` check is a job of a workflow, so its
  check run belongs to the GitHub Actions app: the Actions runner creates it, a
  job cannot attach `actions` to it, and the Actions app has no webhook
  endpoint that turns the click into a workflow run. A button therefore needs a
  separate check run created by a dedicated GitHub App of ours with a webhook
  receiver that holds an App private key and verifies the clicker against
  `ackers`. That is new infrastructure and a standing credential that can write
  labels, for what the label click and the comment command already give, so it
  is not built. (Not tried against a live repository; this follows GitHub's documented
  Checks API, where a button is delivered to the App that created the run.)

### Tiers

Every PR is tested twice (on the PR, then in the queue) on a shared pool of
hosted runners (about 60 concurrent jobs for the organization), and many PRs are
open at once, so a PR runs one fast tier (lint, type-check, build and the unit
tests of what it changed) and the merge queue runs the one full, authoritative
run (Postgres suite with `-race`, PostgreSQL 18, the whole e2e suite). Heavy jobs can move to opt-in self-hosted runners
("Self-hosted runner (opt-in)" below); fork PRs never run there.

| Tier | Events | API CI | Web CI | All-in-one CI | Web E2E | CodeQL |
|------|--------|--------|--------|---------------|---------|--------|
| Fast | `pull_request` | `API static checks` (gates) + `API lint` (vet, staticcheck, golangci-lint) + `Unit tests (changed packages)`: the changed Go packages and every package that imports them, **without** a database (`.github/scripts/go-affected.sh`; `ALL` for `go.mod` or anything it cannot map). No Postgres suite on a PR: the queue runs it. `Migrations (PostgreSQL 18)` only when `migrations`; `Schema-wide tests (PostgreSQL)` only when `schema` (a migration, the role script, `server/internal/infra/postgres/`, `server/tools/lint/tenantsql/` or `server/tools/lint/nullscan/` changed): the tests that read every table (`TestTenantTablesMatchSchema`, `TestNullableColumnsMatchSchema`, `TestDeleteTenantAndUser_EverySchemaTable`, `TestDeleteFKPolicy`, `TestNoDuplicateIndexes_DB`, `TestBatchTriggersDoNotJoinTheirRows_DB`, `TestFindingMergeCoversEveryFindingReference`, `TestAssetMergeCoversEveryAssetReference`) against one Postgres service. Add a new schema-wide test to the `-run` list of the `schema` job in `api-ci.yml`. Skipped on the full tier, which runs them in its shards. `DB tests (changed files)` only when the PR adds or changes a `*_db_test.go` file, or a Go file one is named after (see **API tests** below): those tests against Postgres and Redis, as the app role. Skipped on the full tier | `Web checks`, `Web tests` (the tests the change can affect) | build skipped | the smoke set when `web/` changed (an API-only PR runs no e2e on the PR), plus the request budget check when a page or its data hooks changed; the impacted specs with `run-e2e` or when `web/e2e/` changed | changed language(s) |
| Full | `merge_group`, push to `develop`, a PR with `ci:full` or a changed CI definition | `Tests (Postgres + Redis)`: the suite in 8 shards (`-race` on a push to `develop` only) as the least-privilege app role (isolation tests and grants, decision D-30 now enforced in the queue), PostgreSQL 18, `Release Binaries` (not on a PR); Docker build on `main` | `Web checks`, `Web tests`; `next build` in the queue and on push | images built and smoke-tested | Playwright: all specs in 1 to 4 shards (`web/` or `server/` changed), also on push to `develop`, nightly and for a `release/*` PR | queue: none (the PR head was analysed); push: both |

**Forcing the full tier on a PR:** add the `ci:full` label (it also brings the Postgres suite back to the PR, for a change to SQL, grants or tenant isolation that should not wait for the queue), then re-run all jobs
of the workflow run (or push). Use it for a risky change to concurrency, SQL
grants or the images before it reaches the queue. A PR that changes a workflow
or a CI script always runs the full tier.

### E2E tiers

| Event | Specs |
|---|---|
| `pull_request` | the smoke set (specs tagged `@smoke`) plus any spec the PR edits, when `web/` changed; plus the request budget check (`@budget`, its own job, about 5 minutes) when the PR changes `web/src/app/**`, `web/src/features/**/api/**`, a feature's `hooks/`, `web/src/lib/api/**` or `web/e2e/request-budget.json`, so a page over its budget fails the PR, not the queue |
| `pull_request` with `run-e2e`, or a changed suite (`web/e2e/`, `web-e2e.yml`) | the specs the changed files map to plus the smoke set (impact selection below) |
| `pull_request` with `ci:full`, a changed CI definition, or a `release/*` head branch | all specs |
| `merge_group`, push to `develop`, nightly schedule, manual run | all specs |

Docs-only changes run none of it. The smoke set keeps PR cost low (about eight
specs, one shard); the queue and `develop` run everything, so a regression a
smoke run missed is caught before it reaches `develop`.

### E2E impact selection

Running the whole Playwright suite on every change cost about 24 minutes and
8 jobs. `web-e2e.yml` now runs what the change needs and leaves the rest to the
post-merge run.

- **Tags.** Every test carries an area tag through Playwright's tag option
  (`test('...', { tag: ['@findings'] }, ...)`, or on the enclosing
  `test.describe`). Optional `@smoke` marks the always-run set (eight specs:
  sign-in and route protection, an asset list, a finding page, settings,
  remediation, a scan lifecycle, the dashboard), `@serial` marks a spec that
  must not share a worker, `@budget` the every-page request budget check.
- **Map.** `web/e2e/impact-map.yml` maps path globs to tags. A changed path
  is looked up in this order: `all` (shared web code, auth, middleware, the
  route registry, migrations, e2e infrastructure, dependency files, the e2e
  workflow and actions) runs everything; `areas` adds that area's tags;
  `ignore` (docs, unit tests, other workflows, the Vietnamese catalogs) needs
  no spec; **anything else runs everything**. A change whose paths are all
  ignored selects nothing (`E2E OK` passes without starting a stack). Otherwise
  the specs run are the `@smoke` ones, those with a selected tag, and any
  spec file the change touches. Impact selection applies to a pull request
  with `run-e2e` or a changed suite; a plain pull request runs the smoke set
  (`--impact` off), and the merge queue, a push to `develop`, the nightly run,
  a manual run, a `release/*` pull request and `ci:full` run every spec, as does
  any error in the selector.
- **Plan job.** `plan` (`web/e2e/ci/select.mjs plan`) takes the changed files
  of the pull request or of the queue group (`merge_group.base_sha..head_sha`)
  and the per-spec durations of the newest green run of the branch under test
  (the pull request's base or the pushed branch, so `next` balances with its own
  specs), else of `develop` (artifact `e2e-timings`, written by the `report` job
  of every full push or nightly run; a test counts for the spec file that ran it,
  even when a helper declares it; a spec without a recorded duration costs the
  estimate in `web/e2e/ci/spec-estimates.json` when it has one, else the
  heaviest recorded spec, 60 s when none exist; a spec whose tests are all
  skipped on CI is recorded as 0 and costs nothing). It sets the shard
  count to `ceil(total / 480 s)` clamped to 1 to 14 (about 10 minutes per
  shard with the stack start), assigns specs longest first to the lightest shard, and emits the matrix the shard jobs read with
  `fromJSON`. The request budget job exists only when a `@budget` spec is
  selected (any change to a feature's `hooks/` or `server/`, a page, or
  `web/e2e/request-budget.json`). The selection and the shard plan are in the
  run summary.
- **Long specs.** A spec file is the smallest unit a shard can take. One that
  takes more than 8 minutes is split by its routes into files of their own
  (35, 35b, 35c; 62, 62b; 75a to 75g), each with an estimate until a green run
  records it.
- **Labels.** Only `run-e2e` and `ci:full` start the suite again, through
  `web-e2e-label.yml`: it re-runs the existing Web E2E run (cancelled first when
  it is still going). `web-e2e.yml` itself never starts on a label: GitHub judges
  `E2E OK` by the newest run of the workflow, so a run a label started would hide
  the real result. The same holds for every workflow with a required check
  (`.github/scripts/e2e-label.test.sh`).
- **Gate.** `Web checks` (Web CI) runs `node web/e2e/ci/select.mjs check`: it
  lists the tests with Playwright and fails when one has no area tag, a tag
  is missing from the `tags` list of the map, a listed tag is used by no
  spec, or an area names an unknown tag. The selector's unit tests
  (`web/e2e/ci/select.test.mjs`) run in the same step.
- **Safety net.** Every push to `develop` runs all specs, as does the queue. A red push run opens (or adds a comment
  to) one issue labelled `e2e-regression`, with the run link; the next run that
  executes the suite and passes closes it with its run link (a push the queue
  already tested runs no shard and closes nothing). It is not part of `E2E OK`. The required check keeps its meaning: it fails on a failed or
  cancelled job and passes when the planned jobs passed or the plan was empty by
  design.

Adding an area: add the tag to `tags` and its paths to `areas` in
`impact-map.yml`, and tag the specs.

What runs per pull request (jobs started, including the ~10 s `changes` and
`… OK` jobs; the merge queue still runs the full set):

| PR changes | Fast tier | Full tier (`ci:full`) |
|------------|-----------|-----------------------|
| docs only | 16 | 16 |
| `web/` only | 23 | 30 |
| `server/` only, no migration | 26 (30 when the generated contract changed) | 44 (48) |
| `server/` with a migration | 33 (37) | 44 (48) |
| `server/` + `web/` | 32 | 50 |

The `… OK` aggregators pass when a job was skipped because its area did not
change, but when the area did change they also require that **this event's
tier ran and passed**. `API CI OK` and `All-in-one OK` fail any `merge_group`
or push run that did not compute the full tier; in the queue `API CI OK` fails
unless the race-enabled suite, PostgreSQL 18 and the
release binaries succeeded, and `All-in-one OK` fails unless the image build
succeeded. Nothing reaches `develop`/`main` on the fast tier alone.

Caches: GitHub lets a run restore caches of its own ref, of the default branch
and, for a pull request, of its base branch. A merge-queue ref is none of
these for `develop`, so it restores nothing, and what it writes no other run can
read. API CI therefore neither restores nor saves the Go cache in the queue (see "Affected tests and caches" for what a pull request reuses),
and the Web E2E layer cache (`web/e2e/ci/docker-bake.hcl`) is written by pushes
to `develop` only; pull requests read develop's. Before, queue and PR refs held
about 7 of the 10 GB cache store and evicted develop's entries.

Concurrency: a newer push to a PR cancels that PR's older run
(`cancel-in-progress` only for `pull_request`). Merge-queue runs are never
cancelled, because a cancelled required check ejects the group. Branch pushes,
tags and schedules are never cancelled either.

PR-only steps (Migration Safety, golangci-lint on new code) are skipped in the
queue: they already ran on the PR. API Security and Web Security do not run in
the queue (no required check; the PR and the push scan the change).

### Incremental pull request CI

Once something ran clean, the next push should run only what it touches.
`.github/scripts/changed.sh` (the one place the routing lives) therefore measures
a pull request push against the PR's **last green commit** instead of the base:

1. On `pull_request` `synchronize` (a push to the PR), `green-base.sh` lists the
   PR's commits through the API and walks back from the one before the new head.
   A commit is green when every one of `API CI OK`, `Web CI OK`, `CodeQL OK`,
   `E2E OK`, `All-in-one OK`, `Secret Scanning` and `Workflow Lint` has a
   GitHub Actions check run on it that completed as success, skipped or neutral.
   `security-gate` is left out: it waits for a person's label and says nothing
   about the code. Check runs of other apps do not count.
2. `api`, `web`, `docs` and `migrations` are computed from
   `git diff <green>..<new head>`. An area with no change since reports success
   as *unchanged since `<sha>`* (the job is skipped, which the `… OK`
   aggregators already accept; the notice and the job summary of `Detect ...
   changes` name the commit). A merge of the base into the branch is just a
   commit: what it changed relative to the green commit is what runs.
3. `full` (the `ci:full` label, a changed CI definition) is always decided
   against the base, so a PR that needs the full tier keeps it for the areas that
   run.

It falls back to measuring against the base (everything the PR changes) when:
the event is not `synchronize` (opened, reopened, label events), the PR changes
anything under `.github/` (workflows, scripts, actions, Dependabot, CODEOWNERS:
a CI change re-runs everything, and an earlier check cannot vouch for a changed
CI), there is no green commit among the last 20, or the API cannot be read (no
token, an error). The API-contract comparison and the e2e `http` and `suite`
signals use the same range.

`merge_group` and pushes to `develop`/`main` never use it: they run the full
tier of what they changed (a push to `develop` of a commit the queue already
passed still skips by `queue-verified.sh`). **Why skipping is safe:** the merge
queue is the gate for `develop`. It tests the PR merged onto the current base
with the full tier and `E2E OK` required, so a push that skipped an area on the
PR (or an area whose result is older than the latest `develop`) is still fully
tested before it merges. The PR run is early feedback; what it skips is exactly
what a green earlier run on the same files already vouched for.

Required checks by event:

| Check | Pull request (`synchronize`) | Merge queue / push | Release PR (verified) |
|-------|------------------------------|--------------------|-----------------------|
| `API CI OK`, `Web CI OK` | the areas changed since the last green commit | the full tier of what the group changed | skipped areas, success |
| `E2E OK` | as before (label, suite change), on the incremental range | whenever `web/` or `server/` changed | skipped, success |
| `CodeQL OK` | the changed language(s), incrementally; new alerts vs the base | none on the queue; both on push | no analysis, success |
| `All-in-one OK` | the PR stub (build only on a CI change) | the image build | skipped, success |
| `Secret Scanning`, `Workflow Lint`, `security-gate` | always | always | always |

Local check of the routing: `bash .github/scripts/changed.test.sh` and
`bash .github/scripts/green-base.test.sh`.

Estimate (jobs started per push, from the table above): a docs- or
changelog-only follow-up push on an `server/` + `web/` PR drops from about 32 to
16; a fix confined to `web/` after a green `server/` + `web/` push from 32 to
about 23; a fix confined to `server/` from 32 to about 26 to 33. A push that
repeats the same area (a second fix in `server/`) runs that area again, as before.

### Release pull request fast path

A release PR (head `release/vX.Y.Z` of this repository, into `main`, built by
`cut-release.sh`) carries no new code: its content is a `develop` commit whose
checks all passed, plus the version bump. The merge queue still runs the full
tier on `main`; what the PR does not need is a second full run of the same
content. `release-provenance.sh` (called from `changed.sh`) checks:

- **train** (head is the `merge -s ours` of main over the version commit): the
  merge commit has the version commit's tree; the version commit has one parent,
  a commit **on `develop` for which every required check passed** (`check-ci.sh`,
  the push and merge-queue runs), and changes only the one file the train writes,
  `server/deploy/VERSION`, and sets it to the branch's version;
- **hotfix** (the last tag, `cherry-pick -x` commits, the version commit): the
  tag is the newest and `main` has its tree, every pick has the **same patch-id**
  as the `develop` commit it names, that commit is on `develop` and the
  first-parent `develop` commit that holds it passed its checks, and the version
  commit is as above.

If everything verifies, `changed.sh` reports `api`, `web`, `docs`, `migrations`
and `full` as false with the reason (the sha and "release provenance"), so the
heavy suites are skipped and the aggregators pass; **required check names do not
change**. An extra commit, a file outside the list, a red or unknown `develop`
commit, a fork, or an API error means "not verified" and the PR runs as any other
PR does, with its full tier. `Secret Scanning`, `Workflow Lint`, `Docs check` and
`security-gate` always run. **Why this is safe:** the content was gated on
`develop` (queue full tier, pushes) and the check proves the PR is that content
and nothing else; `main` then gets the queue's full tier. A release PR that
changes `.github/` is not verified, since the allow-list excludes it.

The code-scanning gate (`CodeQL OK`) of a release PR compares with `develop`,
not `main`: the content was already gated there, so what counts is what the
release adds, not the alerts `main` has not caught up with. Other PRs compare
with their base as before (`codeql-new-alerts.sh`).

Tests: `bash .github/scripts/release/tests/test_release_provenance.sh`.

### Early warning and release preflight

**Early warning.** A new high or critical finding on `develop` should be known
the day it lands, not when a release PR first meets it. Two jobs open (or update,
or close) **one GitHub issue each**, labelled `security` and `early-warning`,
and never fail a build (`continue-on-error`, no required check):

- `CodeQL` job *Early warning (develop)*, after the push analysis: the open
  alerts of severity high or critical on `develop` that `main` does not have.
  The issue records the alert numbers; alerts new since the previous scan are
  marked and named in a comment, and the issue closes when none is left.
- `All-in-one CI` job *Early warning (images)*, on a push to `develop` that built
  the images: the fixable HIGH/CRITICAL advisories `image-guard.sh` found
  (`IMAGE_GUARD_REPORT`, uploaded as the `image-guard-report` artifact).

**Release preflight.** `bash .github/scripts/release-preflight.sh` (also locally:
`GH_TOKEN=$(gh auth token) REPO=openctemio/openctem bash .github/scripts/release-preflight.sh`)
lists what would stop the next release: alerts on `develop` absent from `main`
(high and critical block, medium warns), the image advisories of the newest
`image-guard-report` (OS packages block unless the fix is not yet published for the image's architecture, which warns; application dependencies warn), and the
migration numbers added since the last tag (a duplicate or a number below that
tag's highest blocks, through `check-migration-versions.sh`). It exits 1 on a
blocker. The Release Train *Plan* job runs it on the chosen commit and shows it
in the run summary; a blocker fails the plan unless `allow_blockers` is set.
Hotfixes (built on the last tag) skip it. Tests:
`bash .github/scripts/early-warning.test.sh`,
`bash .github/scripts/release/tests/test_release_preflight.sh`.

### Flaky-test quarantine

A flaky test blocks every PR in the merge queue, and a rerun until green hides
the race. Instead, reproduce it (`go test -race -count=200 -run '^TestX$'`,
`npx playwright test --repeat-each=20`), then either fix it in a small PR or
quarantine it while the fix is made:

- Add an entry to `.github/quarantine.yml`: the test
  (`go:<import path>.<TestName>` or `pw:e2e/<spec>.spec.ts::<title>`), the
  tracking issue, an owner, the date added and `fix_by`, at most 14 days later.
- API CI passes the active Go entries to `go test -skip`; Web E2E adds the
  active Playwright titles to `--grep-invert`. Nothing else changes.
- The day after `fix_by` the entry stops applying and the test runs again, so
  an unfixed race shows up again instead of staying hidden; Workflow Lint warns
  about expired entries. Remove the entry in the PR that fixes the race.
- `quarantine.py check` (Workflow Lint) refuses an entry without an issue or
  owner, a fix date beyond 14 days, a Go name that exists in two packages
  (`-skip` cannot tell them apart), and any test whose name says it guards
  security (tenant isolation, authorization, scope, RLS, secrets, signatures):
  those are fixed, never skipped.
- The list is a security-sensitive path, so adding an entry needs the
  maintainer's `security-ack`: a PR cannot silence the test it breaks.

### Toolchain versions

- **Go:** every `actions/setup-go` step uses `go-version-file: server/go.mod`, which
  reads the `toolchain` directive (currently `go1.27.5`). setup-go sets
  `GOTOOLCHAIN=local`, so this is exactly the Go that tests, CodeQL, govulncheck
  and the release binaries use. `server/Dockerfile`
  pins its `golang:` base image separately: bump them with `go.mod`.
- **Node:** every `actions/setup-node` step uses `node-version-file: web/.nvmrc`
  (`26`), the same major as `web/Dockerfile` (`node:26-alpine`). Node 25+ ships
  its own `localStorage`; `web/src/test/setup.ts` points Vitest back at jsdom's.

### Supported PostgreSQL

**PostgreSQL 16, 17 and 18 are supported; 17 is recommended.** The matrix:

| Version | What CI runs | When |
|---|---|---|
| 17 | The whole suite as the least-privilege app role (shards, `-race` on a push to develop) | every pull request and merge group |
| 18 | Every migration plus the schema probes (`Migrations (PostgreSQL 18)` in API CI), and the DB-backed packages as the app role (`api-pg-compat.yml`) | full tier of API CI; nightly on `develop` |
| 16 | The DB-backed packages as the app role (`api-pg-compat.yml`) | nightly on `develop` |

16 and 18 run less often than 17 on purpose, to keep the cost of a pull request down; a failure there is found within a
day, with the commit range in the run history. A migration that needs a newer major than 16 (new syntax, a catalog
column) fails the 16 job: write it so 16 can run it, or raise the supported floor in the same pull request, in this section
and in the install documentation. The images are pinned by digest in `.github/ci-images.txt` and mirrored; bump the
digest in `api-ci.yml` (18) and `api-pg-compat.yml` (16 and 18) together with it.
### Pinned tool downloads

Tools that CI installs from a GitHub release asset (betterleaks, actionlint and
zizmor in `repo-security.yml`, trivy through `./.github/actions/setup-trivy`, gh
through `./.github/actions/setup-gh` on runners without it, buf in `API static checks`,
crane in `ci-image-mirror.yml`) all go through one composite action,
`./.github/actions/fetch-tool`. Inputs: `name`, `version`, `url` (https), `sha256` and
`extract` (the binary's path inside a `.tar.gz` archive; empty when the asset is the
binary itself); outputs: `path` (the binary) and `dir` (the directory holding it, for
`PATH`). The version and SHA-256 stay next to each other in the calling file, where
`.github/tool-pins.tsv` finds them; buf's pin stays in `server/scripts/check-proto.sh`
(also used by `make proto-check`), which API CI reads, and the script skips its own
download when the pinned buf is already in `PROTO_TOOLS_DIR`.

What it does on every run:

1. Restores the archive from the GitHub Actions cache. The key is
   `fetch-tool-<name>-<version>-<OS>-<arch>-<sha256>`; every part comes from the
   workflow file, none from event data.
2. Checks the archive against the pinned SHA-256. A cached archive that does not
   match is discarded with a warning and downloaded again.
3. On a miss, downloads it with retries (`curl -fsSL --retry 6 --retry-all-errors
   --retry-delay 10 --connect-timeout 20`) and checks it. A mismatch fails the step and
   nothing is kept.
4. Saves a fresh download to the cache, but only on a push, a schedule or a manual run:
   a pull request or merge group restores and never saves, so it cannot place an entry
   that another branch reads. A pull request into `develop` restores the entries the
   develop pushes saved. A failed save never fails the job.
5. Checks the SHA-256 once more right before installing the one binary into
   `$RUNNER_TEMP/fetch-tool/<name>-<version>/`. Nothing unverified is executed.

The cache only saves the network round trip: the same tool, version and checks run
either way. When GitHub release downloads fail, jobs keep passing as long as develop
has a cache entry for the pin (an entry not read for 7 days is evicted). A pin bump
has no entry until its pull request merges and develop's push saves one, so a bump
pull request still downloads. The archives are small next to the Go and layer caches.

To add a tool, call the action with its pinned version, URL and published SHA-256
(from the release's checksums file), and add a row with the `checksum` flag to
`.github/tool-pins.tsv`.

### Tool pin freshness

Linters, scanners, signing tools and the like are pinned inline (a version in a
workflow `env`, a Makefile variable, a Dockerfile `ARG`), where Dependabot does not
look. `.github/tool-pins.tsv` lists each pin: the tool, its GitHub repository, whether
upstream versions come from releases or tags, the highest major version we follow
(`golangci-lint` follows v2, the line that reads Go 1.27; betterleaks stays on v1:
v2 drops the allowlists, the ignore file format and the SARIF report we use, and its
`-v` sends found credentials to their providers to check them), the file
and a regular expression that captures the pinned version, and flags (`checksum`: a
SHA-256 sits next to the pin and changes with it; `optional`: the pin may not exist
yet). Add a row whenever you pin a new tool inline.

The weekly **Tool Pin Freshness** workflow runs `.github/scripts/tool-pins.py`. It
opens or updates one issue labelled `tool-pins` with a table of the tools that have a
newer stable release (release candidates are ignored) and closes the issue when
nothing is behind. It uses the `GITHUB_TOKEN` of the job with `contents: read` and
`issues: write`, so it never opens a pull request: a person or an agent bumps the
pins in one pull request and CI runs on it, which is why it needs no GitHub App. A
pin the script cannot find, or a repository it cannot read, fails the run instead of
passing silently (a renamed variable would otherwise turn the check into a check of
nothing); the other pins are still compared and the issue lists what was not checked.
When an organization refuses the job's token (an IP allow list), the tags of its
public repository are read with git, without a token. The Workflow Lint
job runs `.github/scripts/tool-pins.test.sh`. Run it by hand with
`GH_TOKEN=$(gh auth token) python3 .github/scripts/tool-pins.py`.
### Upgrade test

`api-upgrade-test.yml` runs `.github/scripts/upgrade-test.sh`, which does what an operator does on upgrade day,
on a scratch PostgreSQL 17 database:

0. before any database work, when the previous release still shipped golang-migrate, checks that
   `server/migrations/released.json` lists it with exactly the migrations it shipped: `openctem-migrate` takes over an
   install of that release by recording those files and running every other one (`--check-order` runs only this
   step, without a database). The static checks also run `server/scripts/released-migrations.sh --check` against all
   release tags;
1. bootstraps the roles and applies the **previous release's** migrations (read from its git tag with `git archive`)
   with that release's own tool (its `openctem-migrate` built from the tag, or golang-migrate for a release before
   it) as the non-superuser migrator, then checks the result is clean;
2. loads representative rows, `server/scripts/upgrade-test/seed.sql`: three tenants with members and a role grant,
   75 assets, 240 findings in several statuses, sources and severities, a sensor per tenant and 150 audit rows;
3. applies **this tree's** migrations with this tree's `openctem-migrate` as the migrator (the takeover of a database
   the earlier tool migrated) and re-runs the roles script, as the `db-roles` and `migrate` services of the Compose
   stack do;
4. asserts that nothing is pending, that `schema_migrations` holds the runner's fence and is not dirty, that the
   upgraded schema equals a fresh install of this tree (`schema-fingerprint.sql`), that no key table (`tenants`, `users`, `tenant_members`, `user_roles`, `assets`, `findings`, `sensors`,
   `audit_logs`, `roles`, `permissions`) lost a row, that the app role still reads the data, and that the API built
   from this tree starts against the upgraded database as the app role and answers `/health` and `/ready` with 200.

The release to start from is the newest `vX.Y.Z` tag reachable from the commit, other than a tag on the commit itself;
the workflow checks out every tag, and `--prev vX.Y.Z` (or the `prev` input of a manual run) picks another, for example
the release before last. The seed file runs against the **previous** release's schema, so it uses only columns every
released schema has (identifiers, NOT NULL columns without a default, a few stable optional ones): add a table or a
column to it only after the release that introduced it is the oldest one you still upgrade from. A table the seed
cannot fill (a constraint it does not know) is left out rather than faked.

It runs nightly and on release branches, not on pull requests, because it builds the API (about two minutes) and a
migration chain; a migration that fails only on a populated table, or only after the previous release's data, is found
within a day, and always before a release PR merges. Run it locally with a scratch PostgreSQL that has the
`postgres` superuser and trust authentication:

```bash
export SUPER_URL=postgres://postgres@localhost:5432/upgrade_test?sslmode=disable \
  MIGRATOR_URL=postgres://openctem_migrator@localhost:5432/upgrade_test?sslmode=disable \
  APP_ROLE_URL=postgres://openctem_app@localhost:5432/upgrade_test?sslmode=disable
(cd server && go build -o /tmp/openctem-server ./cmd/server)
bash .github/scripts/upgrade-test.sh --server-bin /tmp/openctem-server   # needs migrate, psql, Redis
```

The database must be empty; the script refuses one that already has a schema. Its tag selection and refusals are
tested by `.github/scripts/upgrade-test.test.sh` in **Workflow Lint**.

### Release-note labels

`pr-hygiene.yml` (job Release-note labels) runs `.github/scripts/pr-labels.py` on every same-repository pull request and
adds these labels, so the release notes can show an operator what to read before upgrading:

| Label | Added when the PR |
|---|---|
| `notes:migration` | adds or changes a `server/migrations/*.up.sql` |
| `notes:destructive-migration` | adds a line to a migration that drops a table, column or schema, truncates, renames, or changes a column type (SQL comments are ignored; deleting a migration does not count) |
| `notes:identity` | changes finding identity or fingerprint code (`server/pkg/domain/vulnerability/identity*.go`, `fingerprint*.go`, `secret_fingerprint*.go`, `server/internal/app/ingest/identity*.go`) or the `github.com/openctemio/ctis` version in `server/go.mod` (tests alone do not count) |
| `notes:api-contract` | changes a file in `server/internal/infra/http/handler/` or `routes/`, or `server/pkg/sensorproto/` (tests do not count) |

The labeler reads the changed files through the API as data and runs from the base commit, so
no pull request code runs; a fork pull request gets a read-only token, is skipped, and a
maintainer adds the labels by hand. Labels are only added, never removed: add one by hand when a
rule misses a change, remove one by hand when it over-reports. The destructive label is
informational; the `Migration Safety` check and the `allow-destructive-migration` label still
decide whether a destructive migration may merge.

The release train groups the changelog fragments by these labels. The plan job runs
`.github/scripts/release/fragment-labels.py` once, for the release's own fragments only: a pull
request that adds one fragment gives it its `notes:*` labels, and a fragment of a pull request that
adds several is judged by the files of the commit that added it, or has no heading (rules in
`server/changelog.d/README.md`, decision in RFC-037 section 15). The cut job reuses the file from
the `release-notes` artifact. `server/scripts/changelog.py preview --labels FILE`
prints an **Upgrade notes** block ahead of the categories: the section titles of the fragments
under "Destructive migrations (read before upgrading)", "Database migrations", "Finding identity
and fingerprint changes" and "API contract changes". The block also lists
every `**Upgrade note:**` line of the release's fragments and the titles of their Behaviour
change, Removed and Deprecated sections, with or without labels. A release's fragments are the
ones its tag's tree has and the previous release's lacks (`--ref vX.Y.Z --since-previous
vX.Y.Z`): the GitHub Release prints them under "Changes in vX.Y.Z", and Release Publish's develop
follow-up PR folds them into `server/CHANGELOG.md` in a commit of its own (`post-release.sh`;
the format and the manual command are in `server/changelog.d/README.md`). A fragment whose pull
request cannot be found is named on stderr and only lacks its heading. The tests are
`.github/scripts/release/tests/test_release_note_sections.sh` and `test_fragment_labels.sh`, run
by Release Tooling.

### CI image mirror

Shared GitHub runner IPs exhaust the anonymous pull quotas of `public.ecr.aws`
(`toomanyrequests: Data limit exceeded`) and Docker Hub, and a job then fails
before it runs a single step. CI therefore pulls its third-party images from
GHCR, authenticated with the job's `GITHUB_TOKEN`:

- `.github/ci-images.txt` lists each image as `<source>@sha256:<digest> <name>:<tag>`.
  `ci-image-mirror.yml` copies it with `crane copy` to
  `ghcr.io/openctemio/mirror/<name>:<tag>` (manifest bytes kept, so the digest is
  the upstream one) and verifies the digest. A `docker.io/library/` source falls
  back to `public.ecr.aws/docker/library/`. The daily run re-copies anything
  missing and adds a notice when an upstream tag has moved past its pin.
- The same workflow mirrors every digest-pinned base image of the Dockerfiles
  on `main` of openctemio/sensor (`.github/scripts/ci-image-bases.sh`: only
  `public.ecr.aws/docker/library/*` and `gcr.io/distroless/*`) as
  `<name>:sha256-<hex>`, so a bumped base is mirrored within a day of its merge
  without editing the list, and never moves a tag something else pins. The
  sensor and asset-collector builds (CI, image smoke test and Docker Publish)
  swap each base for its mirror copy through buildx named contexts
  (a script in each of those repositories) and fall back to the upstream while a
  digest is not mirrored yet. asset-collector is private (the job token cannot
  read it), so its bases are in the list.
- Service containers (`api-ci.yml`, `allinone-ci.yml`, `docker-publish.yml`), the
  Semgrep job container and the e2e stack (`web/e2e/ci/compose.yml`) use the
  mirror with `credentials:` from `GITHUB_TOKEN` (workflow `packages: read`).
- The mirror packages are **public**, so fork pull requests and the other
  openctemio repositories (sensor base images, the sdk-go sandbox test) pull
  them anonymously. A new package starts private: make it public once in the
  organisation's package settings; the mirror run warns while one is not.
- Jobs that build our Dockerfiles (their `FROM` lines stay on the upstream
  registries) log in first through `.github/actions/registry-login` (GHCR
  always, Docker Hub when `DOCKERHUB_USERNAME` / `DOCKERHUB_TOKEN` are set; both
  non-fatal), and direct `docker build` / `docker compose pull` steps run through
  `.github/scripts/retry.sh`, which retries with backoff only on registry
  rate limits and transient network errors.
- To add or bump an image: `crane digest <source>:<tag>`, edit the list (and any
  reference that pins the digest), merge; the push to `develop` mirrors it
  before the next CI run needs it.

### Runner pools: the automatic split

Hosted runners cap at about 60 concurrent jobs for the organization and the
self-hosted pool has 14, so neither should sit idle while the other queues.
Each of `API CI`, `Web CI`, `Web E2E` and `CodeQL` therefore starts with the
composite action `.github/actions/ci-pool` in its `changes` job. It sets the
job output `pool` from `github.run_id`:

- `run_id % 100 < CI_SELFHOSTED_SHARE` gives `openctem-ci` (the self-hosted
  label), anything else `ubuntu-latest`. `CI_SELFHOSTED_SHARE` is a whole
  percent 0 to 100, default **20** when the variable is unset, empty or
  invalid; `0` turns the split off. (Workflow expressions have no modulo
  operator, hence a step; `.github/scripts/ci-pool.sh`, tested by
  `ci-pool.test.sh`.)
- One workflow run has one run id, so all its heavy jobs share a pool, and a
  re-run keeps it. Different workflows of the same commit may land in
  different pools.
- The heavy jobs (`API CI` `static`, `test`, `pg18`; `Web CI` `quality`,
  `tests`, `build`; `Web E2E` `build`; `CodeQL` `analyze`) read
  `needs.changes.outputs.pool` in `runs-on`. `CI_RUNNER_HEAVY` (and the
  per-job `CI_RUNNER_CODEQL` / `CI_RUNNER_E2E_BUILD`), when set, win over the
  pool for pushes and same-repository pull requests; `CI_RUNNER_MERGE` wins in
  the merge queue. Light jobs and the Playwright shards are not split.
- **Fork pull requests never get the self-hosted label**: the fork guard in
  the expression is unchanged, and `check-runners.sh` evaluates every approved
  selector for every event, variable set and pool value to prove it (a merge
  group may take the pool, a fork pull request never does).
- To pause the self-hosted pool set `CI_SELFHOSTED_SHARE=0`; to use it more
  set a higher percent (the hosted and self-hosted capacities above suggest
  about 20). Runs already started keep the pool they were given.

### Self-hosted runner (opt-in)

A repository-level runner (labels `self-hosted, Linux, X64, openctem-ci`) can take
the heavy jobs. It runs in Docker and gets its Docker daemon from a separate
`docker:dind` container (`DOCKER_HOST=tcp://dind:2376`, TLS). Nothing changes until
the owner sets repository variables (Settings > Secrets and variables > Actions >
Variables):

| Variable | Used for | Value |
|---|---|---|
| `CI_RUNNER_HEAVY` | the heavy jobs below, on `push` and on `pull_request` from this repository | the runner label, e.g. `openctem-ci` |
| `CI_RUNNER_MERGE` | the same heavy jobs in `merge_group` | the runner label |
| `CI_RUNNER_LIGHT` | the light jobs listed below, on `push` and on `pull_request` from this repository (in `merge_group` they follow `CI_RUNNER_MERGE`) | the runner label |

Every heavy selectable job uses one expression (the pool output is described in
"Runner pools: the automatic split" above):

```yaml
runs-on: ${{ (github.event_name == 'merge_group' && (vars.CI_RUNNER_MERGE || needs.changes.outputs.pool || 'ubuntu-latest')) || ((github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository) && (vars.CI_RUNNER_HEAVY || needs.changes.outputs.pool)) || 'ubuntu-latest' }}
```

- An empty variable means the automatic pool (a share of runs on the
  self-hosted pool, else `ubuntu-latest`). To fall back to hosted only, delete
  the variable and set `CI_SELFHOSTED_SHARE=0`: no workflow edit and no re-run
  of old runs needed.
- **Fork pull requests always run on `ubuntu-latest`.** The repository is public,
  so untrusted code never reaches the self-hosted runner. `pull_request_target`
  workflows, release, publish and signing jobs (`docker-publish`, `release*`,
  anything with `id-token: write` or publishing secrets) are never selectable.
- Light jobs use the same expression with `vars.CI_RUNNER_LIGHT` in place of
  `vars.CI_RUNNER_HEAVY`. GitHub-hosted runners are limited to about 20 at a
  time, so the short first-stage jobs could otherwise queue there while the
  heavy jobs that need them wait and the self-hosted pool sits idle. Selectable
  light jobs: `API CI` / `changes`, `spec`, `api-ok`; `Web CI` / `changes`,
  `contract`, `i18n-tests`, `web-ok`; `Web E2E` / `changes`, `plan`, `report`,
  `e2e-ok`; `All-in-one CI` / `changes`, `allinone-ok`; `CodeQL` / `changes`,
  `codeql-ok`; `Repository Security` / `tree`, `secret-scan`, `actionlint`
  (Workflow Lint), `dependency-review`; `PR hygiene` / `docs-check`,
  `allinone-ok`. Check names do not change.
- These stay on `ubuntu-latest`: `Go cache (develop)` (it fills the GitHub
  cache that hosted pull request runs restore, which a self-hosted runner does
  not write), `Release Binaries`, `API contract report` and `Release-note
  labels` (write tokens; the labeler is checked out from the base commit), the
  e2e regression issue, the Playwright shards, CLA, the security gate and its
  label workflow, and every release, publish and signing job.
- `.github/scripts/check-runners.sh` (Workflow Lint, with its self-test) fails
  when a `runs-on` is anything but a GitHub-hosted label, a matrix of hosted
  labels, or one of the approved selectors (`CI_RUNNER_LIGHT`, `CI_RUNNER_HEAVY`
  with `CI_RUNNER_MERGE`, and the `CI_RUNNER_CODEQL` / `CI_RUNNER_E2E_BUILD`
  overrides). It also evaluates each selector for every event and every set of
  variables: a fork pull request must always get a hosted runner, and a merge
  group never gets `CI_RUNNER_LIGHT` or `CI_RUNNER_HEAVY`.

Selectable jobs: `API CI` / `static`, `test` (Go shards), `pg18`; `Web CI` / `quality`, `tests`, `build`; `Web E2E` / `build`
(the e2e images); `CodeQL` / `analyze`. `Web E2E` / `e2e` stays on GitHub: its
compose stack publishes on `127.0.0.1` of the Docker host and Playwright calls
`http://localhost`, which is another machine behind dind; Playwright's system
libraries also need `sudo`.

**dind caveat.** Containers a job starts (`services:` and `docker run`) run on the
dind host, not on the runner's `localhost`. The DB jobs therefore publish service
ports on a random host port and read it from `job.services.<id>.ports` (or
`docker port`), and use the host `dind` when `runner.environment == 'self-hosted'`,
`localhost` otherwise. A new job that connects to a container it started must do
the same, or stay on `ubuntu-latest`. Never mount the host `docker.sock`.

Rules for anything a selectable job runs:

- **Published ports:** connect to `${{ runner.environment == 'self-hosted' && 'dind' || 'localhost' }}`,
  never a literal `localhost`/`127.0.0.1`. A port published as `127.0.0.1:PORT`
  is not reachable from the runner at all; publish on all interfaces of the dind
  host (it is private to its runner). Talking container to container over a
  `docker network` (the gateway smoke test) needs no host name.
- **No bind mounts from the checkout:** `docker run -v "$PWD/x:/y"` mounts a
  path of the dind container, which does not have the checkout, and the
  container sees an empty directory. Copy files in instead: a named volume
  filled with `docker cp` (`server/deploy/gateway/smoke-test.sh`), or a `docker build`
  (the build context is sent to the daemon). `docker compose config` and builds
  are fine.
- **Name the database user:** jobs run as user `runner`, a command inside a
  container as `root`, so a client without a user logs
  `FATAL: role "root" does not exist`. Every `pg_isready` health check passes
  `-U <user> -d <db>`; `psql` gets a URL with the user, or `-U`.
- **Tools come from setup actions,** not the image: `setup-go`, `setup-node`
  (also before CodeQL's TypeScript extractor and the e2e shard planner), and
  `./.github/actions/setup-gh`, which installs the GitHub CLI (pinned version
  and SHA-256 in the action, tracked in `.github/tool-pins.tsv`) only when the
  runner has none. Every job that calls `gh`, and the fail-fast action, runs it
  first. The runner image provides `git`,
  `jq`, `python3`, `psql`, `curl`, and the Docker CLI with compose and buildx;
  anything else (`yq` in the compose render check) is installed by the step
  when missing, at a version pinned in `.github/tool-pins.tsv`.
- **Environment:** the runner must not export `APP_*` variables (the base
  image's `APP_UID` once did): the API refuses unknown variables under its
  prefixes at start-up, and the config tests check that refusal.

`Web E2E` / `build` (`CI_RUNNER_E2E_BUILD`, else `CI_RUNNER_HEAVY`) only builds
and saves the images, so it needs nothing from the dind host. The Playwright
shards stay on GitHub-hosted runners (see above).

### Workflow security

- **Every action is pinned to a full commit SHA** with a `# vX.Y.Z` comment
  (`uses: actions/checkout@<40-hex> # v7.0.1`). A tag or branch ref can be moved
  by whoever controls the action's repository, and the new code would run with
  the job's token and secrets; a SHA cannot. Workflow Lint runs
  `.github/scripts/check-action-pins.sh`, which fails on any unpinned `uses:`.
  Dependabot (`github-actions`, weekly, minor/patch grouped) bumps the SHA and
  the comment together. To add an action, resolve the release tag to its commit
  (`gh api repos/<owner>/<repo>/commits/<tag> -q .sha`) and pin that.
- **Least-privilege tokens.** Each workflow sets `permissions: contents: read`
  at the top; a job that needs more asks for it itself (for example
  `security-events: write` only on the jobs that upload SARIF, `contents: write`
  only on the job that publishes a release). The repository default for
  `GITHUB_TOKEN` is read-only as well.
- **No `pull_request_target`.** PR workflows run with the PR's read-only token
  and no secrets for fork PRs; nothing checks out a PR head with a write token.
- Downloaded tools are pinned by version and SHA-256 (betterleaks, actionlint, zizmor,
  trivy, crane, gh, buf) and fetched through `.github/actions/fetch-tool`, which checks the
  SHA-256 on a cache hit as well as after a download (see [Pinned tool downloads](#pinned-tool-downloads)).

### Generated contract files

The web console compiles against files generated from the Go API. **None of them
is committed** (root `.gitignore`), so two pull requests can never conflict on
them and the merge queue can test several API changes in one group:

| File | Generated from | By |
|------|----------------|----|
| `server/api/openapi/swagger.yaml` | handler `// @Router` annotations and request/response types | `make -C server swagger` (swag, pinned) |
| `server/api/openapi/routes.txt` | the router | `tools/lint/openapicontract` `TestWriteRouteManifest` |
| `web/src/config/api-route-permissions.json` | the route gates | `tests/unit/route_permission_map_test.go` |
| `web/src/config/authz-matrix.json` | the catalog, the built-in roles, the role templates, the route gates, the data-scope registry | `cmd/gen-authz-docs` ([authorization-reference.md](../architecture/authorization-reference.md)) |
| `web/src/lib/api/generated/api.types.ts` | the spec | `web/scripts/generate-api-types.sh` |

`make -C server contract` writes the first four (needs Go), `npm run
generate:api-types` in `web/` the fifth (needs Node); **`make generate`** at the
root runs both, and **`make generate-docker`** does the same in throwaway
`golang`/`node` containers when the host has only Docker
(`scripts/generate-in-docker.sh`). Run it after pulling and after changing a
handler, a route or its gate. `npm run dev/build/type-check/lint/test` refresh
the web types when the spec is newer and stop with that hint when a file is
missing (`web/scripts/ensure-generated.mjs`). Everything that builds the web
console generates first: Web CI, Web E2E, All-in-one CI, Web Security's image
scan and Docker Publish use the composite action
`.github/actions/generate-contract` before `docker build web`. The web
Dockerfile itself does not generate (its context is `web/` only): build the
image after `make generate`, as `make allinone` does.

The checks, on the generated output:

- **API CI → OpenAPI Contract** (`server/scripts/check-openapi.sh`) generates the
  spec, then checks it against the handlers and the router
  (`tools/lint/openapicontract`): every annotation is in the spec and back,
  every documented operation is routed, every route is documented or in the
  shrink-only `api/openapi/undocumented-routes.txt`, path parameter names agree
  or are in `api/openapi/param-name-drift.txt`. The test jobs generate the spec
  too, for the tests that read it (the filter-param drift test).
- **Web CI → API contract** generates the files once per run and hands them to
  `Web checks` (artifact `contract`), which builds the TypeScript types and runs
  tsc, ESLint and Vitest (including the endpoint check against `routes.txt`)
  against them. For an API change it also generates the **base's** contract
  (merge base / queue base / previous tip) and compares:
  - when the contract changed, `Web checks` runs even though `web/` did not
    change, so the web is proven to compile against the new contract;
  - `tools/openapidiff` writes the difference to the job summary and to one
    pull request comment, updated on every push (job `API contract report`, the
    only job with a write token; it runs no pull request code, and fork pull
    requests only get the summary): operations removed or added, parameters
    that became required, request/response schemas that changed
    (`tools/lint/openapischema`; descriptions and `format` are ignored because
    swag is not byte-reproducible across machines), **route gate changes** of
    the web permission map (review them as authorization changes) and
    registered routes added or removed. Breaking changes are reported, not
    failed: a reviewer decides whether one is intended.

Locally:

```bash
make generate          # every contract file (Go + Node)
make generate-docker   # the same, with only Docker
make check             # generate, the OpenAPI contract check, then tsc
```

**Deploying a bind-mounted checkout** (the API under air, the web under `next
dev`): a `git pull` that deletes or changes nothing generated still leaves the
files stale, so run `make generate-docker` (or `scripts/generate-in-docker.sh
<checkout>`) after every pull. `next dev` and air pick the new files up.

### What the API jobs check

| Job | Notes |
|-----|-------|
| *All of the rows down to Test shards are steps of one job, `API static checks`.* | |
| Migration Safety | PRs only. Flags destructive migrations against the base. |
| Migration Versions | `.github/scripts/check-migration-versions.sh` (tests: `check-migration-versions.test.sh`). `openctem-migrate` applies every migration a database lacks (RFC-130), so a version only has to be unique. Fails if two migrations share a version; with a base (on a PR the commit its test merge was made from, `.github/scripts/pr-base-commit.sh`, so a migration that lands while the run waits is not reported as removed; `merge_group.base_sha` in the queue; develop before a push), also if a merged up file is changed, removed or renamed (a fix is a new migration; a baseline replacing the chain is the exception), and if an added version is neither a valid UTC timestamp `YYYYMMDDHHMMSS` nor a legacy six-digit number above the base's highest legacy one (a legacy number above it is a warning). On a PR a version the base also uses (looked up on the live base branch too), and a legacy number at or below the base's, are only warnings: the step below moves them for the run, and `make -C server migration-renumber` for good. Two migrations of the same PR with one version still fail. |
| Renumber this PR's clashing migrations | PR only, in `API static checks` and every DB test shard: `.github/scripts/pr-migration-renumber.sh` (tests: `pr-migration-renumber.test.sh`). CI tests the PR merged into its base; when a PR migration's version is also the base's (or another's of the PR), or is a legacy number at or below the base's highest legacy one, the runner's copy of it and of the PR's later migrations gets new UTC timestamp versions (in order, references to the old file stems rewritten), and a byte-identical copy of a base migration (a stacked PR's inherited file) is ignored. Nothing is committed; each change is a warning annotation. The merge queue and pushes never renumber: there, a clash fails `Migration Versions`. |
| SQL Schema Drift | `server/scripts/check-sql-schema.sh`: prepares every SQL statement against a migrations-only database. |
| Security Gates | `server/scripts/security-lint.sh` (checks out `sensor` and `sdk-go` alongside), tenant-scope analyzer, sensor vocabulary guard, and the check for values written into SQL text (`tools/lint/sqlvalues`: `pq.QuoteLiteral` of a value that is not a constant, or `%s`/`%v` inside quotes in a formatted statement, fails unless `allow.txt` lists the place with a reason). |
| OpenAPI Contract | See above. |
| Gateway Routing | `server/deploy/gateway/smoke-test.sh` (every plane's routing against stub upstreams) + renders the production compose files. That `planes.caddy` matches the plane table is a unit test (`routes/plane` `TestGatewayPlanesFile`). |
| Test shards | `.github/scripts/go-shard.sh check` proves the test shards below (8, 6 and 3) cover every package and every top-level test of a split package exactly once. |
| Lint (steps of the job `API lint`, which runs next to `API static checks`; the golangci-lint cache and the staticcheck binary are cached) | `go vet`, staticcheck, and golangci-lint v2.14.0 on **new** code only (PRs: `make lint-new` with `--new-from-rev` against the commit the test merge was made from, through `.github/scripts/effective-base.sh`). `make -C server lint-ci` runs the same locally. |
| Tests (Postgres + Redis) | PRs (when `server/` or shared files change), merge queue and pushes. `go test -timeout 20m` against Postgres 17 + Redis 7 service containers. Full tier: eight parallel shards, `-race` only on a push to `develop`; fast tier (PR): no `-race`, six. The four packages that hold most of the run time and run their tests one after another (`tests/unit`, `tests/integration`, `internal/infra/http/routes`, `internal/infra/postgres`) are split by top-level test name over every shard, each slice in its own `go test` process so it keeps the database to itself; every other package goes whole to one shard (`.github/scripts/go-shard.sh`, run by `go-shard-run.sh`). Before, `tests/integration` alone held one shard for about 16 minutes while the others finished in 7 to 14. Both splits run the same tests, each with `OPENCTEM_TEST_DB_REQUIRED=1` so `internal/testdb` fails instead of skipping, then `.github/scripts/check_test_skips.py` fails the job if a test was skipped that `.github/test-skips.txt` does not name. |
| (least-privilege role) | Part of `Tests (Postgres + Redis)` in the full tier: each shard bootstraps a fresh database with `server/deploy/postgres/least-privilege-roles.sql`, applies every migration as `openctem_migrator`, re-runs the script, then runs the suite as `openctem_app` (DML only), with `DATABASE_MIGRATE_URL` for tests that replay a migration and a superuser `DATABASE_ADMIN_URL` only for `testdb.PrivateDatabase` and `TestLeastPrivilegeRoles`. It fails if a migration needs a superuser or the API needs more than DML. Until 2026-10 this was a second job that ran the whole suite again (6 shards); with row-level security not enabled on any table, the app role's run also proves the owner's, so the duplicate was removed. When RLS is enabled (the owner bypasses it), add an owner-role run back. See `server/docs/deployment/database-roles.md`. |
| Migrations (PostgreSQL 18) | Full tier, and on a PR that changes `server/migrations/` or `server/deploy/postgres/`. Applies every migration to a fresh PostgreSQL 18 database (the next major; the suites above run on 17), then runs the schema probes that read the catalog (`TestCheckSensorRename`), then the migration order check (`.github/scripts/migration-order-check.sh HEAD^1`): one database gets the base commit's migrations and then this tree's (what every running install sees, a migration merged after a higher version running last), another only this tree's in version order, and their schema fingerprints (`schema-fingerprint.sql`) must be equal. **On a pull request a difference is only a warning** (`MIGRATION_ORDER=warning`: it often means other migrations landed meanwhile, and a PR need not refresh its branch for that); the merge queue and `develop` fail on it, since the queue tests the PR on top of the latest `develop`. PostgreSQL 18 records each column's NOT NULL as a `pg_constraint` row (`contype = 'n'`), so a migration or probe that reads `pg_constraint` must filter on `contype`. The image comes from the CI mirror, or its upstream with the same digest until the mirror has it. |
| Release Binaries | Merge queue and pushes to `develop`. Builds and uploads static linux/amd64 `cmd/server` and `cmd/bootstrap-admin` binaries. |

**Pushes to `main`** run no heavy suite: `main` receives only release and hotfix PRs that the merge queue and the PR-into-`main` scans already gated, and the tag build (`docker-publish.yml`) has its own image guard. A push to `main` runs CodeQL (baseline of the default branch), Repository Security, PR hygiene, Release Tooling, the CLA and observability checks (path-filtered), and the release workflows; API CI, Web CI, All-in-one CI, Web E2E and the `paths:`-filtered API/Web Security scans run on `develop` pushes only. The image scans of API/Web Security still run weekly and on a PR into `main`.

All Go jobs run with `GOWORK=off` and `working-directory: api`.

## Affected tests and caches

Research 296 sets the target: a pull request's whole pipeline in 10 minutes at
p50. A pull request does not need the whole suite to know whether it broke
something, so it runs the tests the change can reach, and reuses the build
output of develop. The merge queue and a push run everything, so nothing
reaches `develop` on the narrowed set alone, and `API CI OK` / `Web CI OK`
(the required checks) are unchanged.

**API tests.** `.github/scripts/go-affected.sh` lists the packages a PR
changes plus every package that imports one of them, tests included (the
module's import graph from `go list`). A change it cannot place runs
everything: `go.mod`, `go.sum`, `migrations/`, `configs/`, `deploy/`,
`scripts/`, the `Makefile`, anything outside `server/` except documentation and
`web/`, the generated-docs file that a test compares, and every `ci:full` or
CI-definition change. Markdown, `server/docs/` and `server/changelog.d/` select
nothing. A pull request runs `Unit tests (changed packages)` over that selection,
without a database; the Postgres suite runs in the full tier only (merge queue,
push, `ci:full`, a changed CI definition). There the `spec` job plans the run
once (`go-plan.sh`: 8 shards with the race detector) and publishes the plan as
the `go-plan` artifact so every shard reads the same one.

**Go tests that read web files.** Some tests in `server/` read the web
console (the page route tree, permission constants, translation catalogs,
fixtures). A change that touches only such web files runs no Go job, so a
mismatch first showed in the merge queue after a server change. `scope.sh`
sets `web_reads` when a changed file lies under a prefix of
`.github/api-reads-web.txt`, and the job `Unit tests that read web files`
(`webreads`, no database, `go test ./tests/unit/...`) then runs on the pull
request and in the queue, also when no Go file changed; the full tier already
runs it in `test`. `API CI OK` requires it. The list is kept true by
`TestWebReadsAreCoveredByTheCIFilter`, which collects the `web/...` paths the Go
tests name as string literals and fails when one lies outside the prefixes.

**DB tests on a pull request.** `Unit tests (changed packages)` has no
database, so before this job a broken `*_db_test.go` first failed in the merge
queue and evicted its group and every group behind it. `.github/scripts/go-db-tests.sh`
(called by the `changes` job over the same range as `changed.sh`, so an
incremental run measures since the last green commit) selects the top-level
tests of every `*_db_test.go` the PR adds or changes, and of the
`*_db_test.go` files named after a non-test Go file it changes: `<stem>.go`
selects `<stem>_db_test.go` and `<stem>_*_db_test.go`, also with a trailing
`_repository` dropped (`asset_repository.go` selects `asset_*_db_test.go`).
Deleted files, helper files without tests and migrations select nothing (a
migration runs `Schema-wide tests (PostgreSQL)` and `Migrations (PostgreSQL 18)`;
its own test is a `*_db_test.go`). The `dbtests` job, `DB tests (changed
files)`, then runs one `go test -run '^(...)$'` over the selected packages
with the services, role bootstrap, migrations and environment of `Tests
(Postgres + Redis)`, skips the quarantined tests (`.github/quarantine.yml`),
fails when the selection ran no test, and runs `check_test_skips.py` on its
output. One job, 20 minute timeout, only on a pull request on the fast tier;
skipped when nothing is selected. When it runs, `API CI OK` requires it. The
merge queue and pushes still run the whole suite. A change in a file that no
DB test is named after is caught in the queue only, as before.

**Skipped tests.** In the jobs with PostgreSQL and Redis a skipped test fails
the job (`.github/scripts/check_test_skips.py`) unless
`.github/test-skips.txt` names it with a reason; that list only gets shorter.
A test whose precondition is missing calls `testneed.Skipf` (or
`testdb.Skipf` for PostgreSQL and Redis): it skips on your machine and fails
in CI. See `server/docs/specs/skipped-tests.md`.
The e2e suite has the same rule: each Web E2E job checks its own results with
`web/e2e/ci/check-skips.mjs` and fails on a skipped test that
`web/e2e/ci/skips.txt` does not name with an owner and a reason, and on a
missing or empty result file. A listed test that ran is a warning: remove its
line.

**API shard balance.** The full runs record each package's run time
(`go-durations-*` artifacts merged into `go-durations`, kept 14 days). The next
plan downloads the newest and deals the whole packages out longest first to the
least loaded shard (`go-shard.sh`, `GO_SHARD_DURATIONS`); without it the
packages are split by a checksum of their name. Either way `go-shard.sh check`
proves every selected package and every test of a split package lands on
exactly one shard, so a stale or wrong durations file only unbalances shards.

**Go caches.** `.github/actions/go-cache` restores the module cache (keyed by
`go.sum`) and the build cache (keyed by `go.sum`, the Go version and the date,
with fallbacks to older entries) in every API job. Pull requests only restore.
The `Go cache (develop)` job saves them on a push to develop, at most one build
cache a day. `go test` also reuses a cached result for a package whose inputs
did not change, and a restored build cache means a PR compiles only the
packages it touched. A merge-queue ref restores nothing (see Caches above).

**Web tests.** On a pull request `web-select.sh` selects the Vitest files
Vitest relates to the changed files through its module graph
(`vitest list --changed`), plus every test that reads source files from disk
(the repository's rule checks), which no import relates. It runs everything
when the API contract changed, when the `ci:full` label is set, or when a
changed file is not plain source under `web/src` or `web/console/src` (a
config, the lockfile, `web/src/test/`, a script, `.github/`). A selected run
skips coverage upload, since a partial run would read as a drop; develop's
baseline comes from the full runs. Shards are balanced by the recorded run time
of each test file (`web/vitest.sequencer.ts`; the `vitest-durations` artifact
travels with the `contract` artifact), falling back to Vitest's own split.

**Web checks.** The TypeScript incremental state (`tsconfig.tsbuildinfo`) and
the ESLint cache (content strategy) are restored from develop's newest entry
and saved by a push to develop, one entry a day. `Build` (`next build`) runs in the
merge queue and on push to develop, never on a plain pull request (runner
cost). On a push it is skipped when the push changed only tests, Playwright
specs or documentation (`web-build-needed.sh`); its `.next/cache` was already
cached by source hash.

**Bundle checks.** After the build, `Build` runs the tenant-bundle check
(`web/scripts/check-tenant-bundle.sh`: the tenant image holds no platform
console routes) and the route JavaScript budget (`web/scripts/route-js-budget.mjs`,
numbers in `web/scripts/route-js-budget.json`: first-load JS per route and the
median). Both run in the merge queue, so a change that pushes a route or the
median over budget is ejected from the queue instead of turning develop red
after the merge; a pull request does not run them. To check before queueing,
run `npm run build` then `node scripts/route-js-budget.mjs --top 20` in `web/`.
`Web CI OK` requires `Build` in the queue and on push.

Trust: the durations artifacts only steer load balancing. They are named by the
workflows of `merge_group` and `push` runs (pull requests never upload them),
read as JSON objects of numbers, and cannot remove a test from the plan.

## Build images once

Before this, every workflow of a commit rebuilt the same images: All-in-one CI
(plain `docker build`, no cache), Web E2E (bake) and, at a release, Docker
Publish. `build-images.yml` is a reusable workflow that builds
each CI image **once per content key**; every caller gets it by digest.

**Key** (`.github/scripts/image-key.sh <image>`): a sha256 over the git tree
hashes of what the image's Dockerfile copies (`api` for the API;
`web`, `api` and the `generate-contract` action for the web app and the
console, which compile against contract files generated from the Go source;
`deploy/allinone`, the gateway and the three component keys for the all-in-one),
plus the Dockerfile path, target, build arguments, and the blobs of
`build-images.yml` and `image-key.sh` themselves (a change to how images are
built or keyed re-keys every image; there is no manual builder version). CI
images take no commit-specific build argument, so the key is content, not
history: a web-only PR has the same API key as `develop` and reuses its image;
a docs-only change changes no key.

**Who calls what.** `build-images.yml` holds `packages: write`, so only push and
merge-queue events call it (the caller job has
`if: github.event_name != 'pull_request'`). A pull request calls
`resolve-images.yml` instead: read-only (`packages: read`,
`attestations: read`; no `packages: write`, no `id-token`), it resolves the
images `develop` already built for the same keys and returns them only when ALL
requested images resolve; otherwise the caller builds locally, as before. A
pull request never pushes a tag. `.github/scripts/pr-no-package-write.sh`
(self-test in Repo Security) fails when a `pull_request` workflow has a job that
can hold `packages: write` without such a guard.

**Flow** (push and merge queue)
1. `plan` computes the keys and asks `.github/scripts/ci-image-resolve.sh`
   for each: does an image exist whose build provenance attestation verifies
   (signer workflow = this repository's `build-images.yml`, repository, source
   ref, not a self-hosted runner; see below)? If so, nothing is built.
2. `contract` (its own job, `contents: read` only) generates the contract files
   the web images compile against and hands them over as an artifact.
3. Missing images build in a matrix (api, and web + console in one
   job). Inside a lock (job concurrency keyed by image group, key and commit: GitHub cancels all but one waiting job of a group) the job
   checks again, so two workflows racing on one key build once. The build uses
   buildx with the registry cache `ci-images/<image>:buildcache`, written by
   pushes to `develop` only (never by a merge-queue run), and kept in the
   `ci-images` packages, apart from every release cache. Then
   `actions/attest-build-provenance` signs the digest, through
   `.github/actions/attest-provenance`: the public transparency log now and
   then answers 500 for a few minutes, so the step is tried three times (at
   once, after 30 s, after 90 s) and fails the job when the third attempt
   fails. An image is never used without its attestation.
4. The all-in-one is built `FROM` the pulled component digests.
5. `collect` verifies again and returns `api`, `web`, `console`,
   `allinone` as `ghcr.io/openctemio/ci-images/<image>@sha256:...`, and `push`.

**Keeping images current.** An image keyed by content can go stale without its
content changing: the web and console images upgrade their OS packages in the
`alpine-patched` stages (`apk upgrade`), and an advisory that lands after the
image was built makes image-guard fail every run that reuses it (the merge
queue stops). Three rules prevent that:
- Every `apk upgrade` in a Dockerfile upgrades every package, never a named
  list: a list (`libssl3 libcrypto3`) kept busybox at a version with a fixed
  advisory. `check-os-patch-stages.sh` fails on a named list.
- The OS patch stages are never read from a layer cache. `build-images.yml`
  passes `no-cache-filters` (`alpine-patched`, `alpine-patched-prod`, and the
  `console` and `production` stages that upgrade zlib and add libraries on top)
  to the web and console builds, because the registry cache would restore the
  `apk upgrade` layer unchanged (same instruction, same base). The Dockerfile
  also takes `ARG OS_PATCH_EPOCH` in those stages; bump the date to force a
  refresh by hand and re-key the image. Release builds use no cache at all
  (`check-release-no-cache.sh`). `check-os-patch-stages.sh` fails when a patch
  stage lacks the argument or is missing from a web build's filters.
- A reused image must be recent. `ci-image-resolve.sh` treats an image whose
  build time (the `created` field of its image config) is older than
  `CI_IMAGE_MAX_AGE_HOURS` (default 6, 0 turns it off) as missing, so the next
  push or queue run rebuilds it with current packages; a develop push re-tags
  the plain key with the fresh image, a queue run uses its own `q-` tag. An
  advisory is therefore never blocking for longer than that window plus the
  vulnerability database delay, and no one edits a Dockerfile for it. A pull
  request run resolves read-only: it reuses an image only while it is recent and
  otherwise builds locally (fresh packages), so what it proves is that a local
  build passes image-guard, not that the shared image does.
- The age is judged once per run. `plan` records the time as its `now` output
  and every later resolution of the same run (the build jobs' recheck inside the
  lock, the all-in-one job, `collect`) passes it as `CI_IMAGE_NOW`, so they all
  measure the age against the same moment. Without that, an image 5h59m old when
  `plan` chose to reuse it was "too old" when `collect` resolved it minutes
  later and the run failed with `no verified image` although nothing was wrong.
  The attestation checks are unchanged and still run on every lookup; only the
  clock is shared. An image built during the run is newer than `now` and always
  counts as fresh. `resolve-images.yml` (pull requests) resolves once per run
  and needs no shared time.
- The build time is the image's `org.opencontainers.image.created` label, which
  every build in `build-images.yml` sets to the run's `plan` time, and only
  without it the config's `created` field. A build that is served entirely from
  the layer cache (the api image, whose only upgrade is a pinned base) reuses
  the cached config, so its `created` stays the date of the first build; judged
  by that, a rebuilt image was rejected at once and every run failed at
  `collect` until the key changed. The label changes the config on every build.

**Callers** pull the digest and tag it as the old local name (`local/openctem-server:e2e`,
`local/openctem:ci`, ...), so everything after the build is unchanged. When
`push` is `false` (below) they build locally exactly as before.

**Trust**
- Only a push to `develop` or `main`, or a merge-queue run, pushes. Fork pull
  requests, Dependabot and every other pull request never do: they build locally
  when develop has no image for their keys.
- Tags are hints, never trusted. A consumer uses the digest only after
  `gh attestation verify --deny-self-hosted-runners` shows it was built by this
  repository's `build-images.yml`, and the attestation's source ref is:
  `refs/heads/develop` or `refs/heads/main` for the plain tag `<key>` (what every
  consumer trusts); or, for the queue tag `q-<commit sha>-<key>`, the
  consumer's OWN merge-queue ref (a consumer in a queue run only; another queue
  entry's image is refused). A queue build can never satisfy the plain `<key>`.
- Overwriting a tag or pushing an unattested image gains nothing; that image is
  ignored and rebuilt.
- No step that runs third-party code (npm, Go tooling) holds a registry
  credential or a token with `packages: write`: the contract files come from the
  separate `contract` job, `npm ci` there runs with `--ignore-scripts`, and
  `GH_TOKEN` is set only on the steps that resolve images.
- Every pushed image has a build provenance attestation (`id-token` and
  `attestations: write` on the build jobs only).
- Owner setting, once: GHCR package settings, "Manage Actions access", for the
  release packages and the `mirror/*` packages: keep this repository's workflow
  access at read (or none), so no workflow, whatever its permissions, can
  overwrite them. Only the `ci-images/*` packages need write access.

**Retention** (`ci-images-prune.yml`): versions older than 14 days are deleted,
except digests named in the body of a draft or pre-release release. The token
needs package admin rights (package settings, "Manage Actions access").

**Release images are not CI images.** Docker Publish bakes `VERSION`, `COMMIT`,
`BUILD_TIME` and the OCI version labels into each image (the API's `GET
/api/v1/version`, web Help > About), and builds linux/amd64 and linux/arm64.
A CI image has none of those, so promoting it (retag, sign, SBOM) would ship a
binary that reports no version. Promotion needs the version to come from a
runtime file or label that is not part of the image content; until then the
release builds its own images, from the registry cache.

## Work done once per run

Setup that every job of a run needs is done once and handed over:

- **OpenAPI spec** (`api-ci.yml`, job `spec`): `make swagger` takes 1.5-2
  minutes and every test shard ran it (8 shards on the
  full tier; in the merge queue nothing is cached). One job generates it and
  uploads `openapi-spec`; the shards download it.
- **Images** are built once per content key across workflows
  (Build images once, in `build-images.yml`).
- **Contract files** are generated once per workflow and passed on as the
  `contract` artifact (`web-ci.yml`); `build-images.yml` generates them once for
  the web and console images together.

Not shared on purpose: the Go and npm caches (a merge-queue ref can neither read
nor share them, so a job there starts cold regardless; pull requests restore
develop's, see the next section), `go vet`/`staticcheck`
versus golangci-lint (`//nolint` handling differs), and the
`tools/lint` guards that run both as named gates in `API static checks` and
inside the test shards (removing them from the shards would make the shard
cover-every-test check depend on the static job).

## Releases

**One tag, `vX.Y.Z` on `main`, releases the whole product.** API and web always
share the version. There is no separate web release any more. The rule, the
cadence and the tooling are [RFC-037](../rfcs/RFC-037-versioning-and-release-train.md);
how to run a release is [Versioning and releases](../architecture/versioning-and-releases.md).

- **Release train every other Monday**, plus immediate patch releases for
  security and critical fixes. Run **Release Train** (Actions); do not tag by
  hand.
- `docker-publish.yml` and `release.yml` both trigger on `v*`.
- A tag's checkout installs its own version, and `develop` never carries a
  version. The release branch adds one file, `server/deploy/VERSION` (`vX.Y.Z`),
  which `setup.sh` reads into `.env` (`OPENCTEM_VERSION`); the compose files
  have no default (`${OPENCTEM_VERSION:?...}`) and `versions.yaml` has no
  platform version. The API and web report the version they are built with
  (ldflags from the tag). `main` is merged back into `develop` after every
  release (a real merge): the tag becomes reachable, and a hotfix fix that
  never reached `develop` lands there instead of being dropped.
- Hotfix mode (`cut-release.sh --mode hotfix`): a picked merge commit (the
  queue merges with merge commits, so a PR's merge commit is what people pass)
  is cherry-picked by its first-parent diff (`-m 1`); the version checks run
  with the scripts of the previous tag's own tree, so a layout change after
  that tag (for example `versions.yaml`) cannot fail the hotfix. When the
  post-release merge of a hotfix conflicts only because `develop` moved on,
  `post-release.sh` records the tag with `merge -s ours` if every change in the
  tag's range (except the version commit) is already on `develop`, checked by
  patch-id or by the `-x` origin being reachable from `develop`; a fix that
  exists only on `main` is still refused (exit 3) for a hand-made back-merge.
- `ui/vX.Y.Z` tags are the old `openctemio/ui` tags, imported with its history.
  They release nothing: the `v*` glob does not match across `/`. Never create one.
- `vX.Y.Z-staging` (or a manual dispatch with `environment: staging`) publishes
  `vX.Y.Z-staging` + `staging-latest` instead of `vX.Y.Z` + `latest`.
- Releases v0.1.x–v0.8.0 on this repository's Releases page are the API releases
  from before the merge; the old web releases stay on the archived `openctemio/ui`.

```bash
# a release: Actions > Release Train > Run (dry_run first), or
gh workflow run release-train.yml --ref develop -f dry_run=false

# manual publish of an existing version (e.g. a staging build)
gh workflow run docker-publish.yml -f version=v0.9.0 -f environment=staging
```

### Images

**Release builds read nothing from shared mutable state.** `docker-publish.yml`
uses no registry layer cache (`cache-from`/`cache-to`): any job in this
repository holding a `packages: write` token (a merge-queue run of a same-repo
PR, for example) could overwrite a `buildcache-<arch>` tag in the release
packages, and the release build would then take its layers from there and sign
them. Every layer now comes from the tag's sources and the digest-pinned base
images; the smoke build and the push-by-digest build of one job share that job's
own builder cache, so the image is still compiled once per architecture. The
service containers of the all-in-one smoke test are pinned by digest as well.
Legacy `buildcache-amd64`/`buildcache-arm64` tags in the release packages are no
longer read and can be deleted.

All images go to GHCR, are multi-arch (linux/amd64 + linux/arm64), are built on a
**native** runner per architecture and smoke-tested there (config arch, ELF
`e_machine`, the binary executes) before anything is pushed, then merged into one
manifest list per tag, signed with cosign (keyless) and given an SPDX SBOM that
is attached to the GitHub Release, and a signed SLSA build provenance
(`actions/attest-build-provenance`, stored in the registry next to the image;
`gh attestation verify oci://<image>:<tag> --owner openctemio`).

Before the push, each image also passes the **image guard**
(`.github/scripts/image-guard.sh`), which the merge queue runs on every image
build too (`allinone-ci.yml`):

- its unpacked size stays under the component's budget (set about 15% above
  its size; raising one needs the reason in the commit message), so a stray
  `chown -R`, a duplicated binary or a toolchain left in the runtime stage
  fails instead of shipping;
- it runs as a non-root user (the gateway is the one listed exception, for
  its root-owned volumes);
- no file is setuid or setgid;
- no OS package has a HIGH or CRITICAL advisory with a fix (trivy). Advisories
  in application dependencies are printed as warnings; govulncheck and
  `npm audit` gate those in API and Web CI.

The guard reads the filesystem with `docker export`, never a shell inside the
image, so images without a shell are checked the same way.

| Image | Built from | Contents |
|-------|-----------|----------|
| `ghcr.io/openctemio/openctem-server` | `server/Dockerfile` (`production` target) | The server (API), port 8080. Published as `openctem-api` up to v0.22.x |
| `ghcr.io/openctemio/openctem-web` | `web/Dockerfile` | Next.js console, port 3000 |
| `ghcr.io/openctemio/openctem` | `deploy/allinone/` FROM the two above + `server/deploy/gateway` | All-in-one: API + web + Caddy gateway. `GATEWAY=on` (default) serves only 443; `GATEWAY=off` serves 8080 + 3000. Postgres/Redis external. |
| `ghcr.io/openctemio/migrations` | `server/Dockerfile.migrations` | One-shot migration runner |
| `ghcr.io/openctemio/seed` | `server/Dockerfile.seed` | Seeding utility |

**Legacy names.** During a transition window `ghcr.io/openctemio/ui` receives
the same manifests as `openctem-web` (`crane copy`), so existing compose files,
Helm values and `docker pull` lines keep working. The window ends when the
`legacy` field of the matrix entry in `docker-publish.yml` is blanked. The
server image is `openctem-server` from v0.23.0 and has no copy under an old
name: `openctem-api` (v0.9.0 to v0.22.x) and `api` (v0.8.0 and earlier, plus
copies of v0.9.0 to v0.22.x) keep the tags they have and receive no new ones.
`ui` and `api` are also the only names that hold v0.8.0 and earlier. The copy
is best effort: when it is refused the step warns and the release goes on
(v0.9.0 has no `ui` copy). The shipped Compose file and Helm values use the
current names.

**Docker Hub** mirroring (`mirror-to-dockerhub`) runs only when the
`DOCKERHUB_USERNAME` / `DOCKERHUB_TOKEN` secrets are set. They currently are not,
so bare `openctemio/<name>` references (Docker Hub) do not resolve: always use
the `ghcr.io/openctemio/…` names.

Verify a signature:

```bash
cosign verify ghcr.io/openctemio/openctem:vX.Y.Z \
  --certificate-identity-regexp '^https://github.com/openctemio/openctem/.github/workflows/docker-publish.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

### Release archives

`release.yml` calls `release-dist.yml`, which runs
`.github/scripts/release/build-dist.sh` (the same script a pull request
dry-runs) for:

- `openctem-server`, `openctem-gateway`, `openctem-web`, `openctem-console`
  archives for linux/amd64 and linux/arm64 (web and console on a native runner
  per arch: their bundles hold native modules);
- `bootstrap-admin` for linux, darwin (amd64, arm64) and windows/amd64;
- `openctem-image-kit` (`deploy/airgap`);
- `openctem-compose` (`server/deploy`, tracked files only, without tests, with
  the release's `VERSION`): the one-command Compose install (`install.sh`)
  without a git checkout.

Go builds are static (CGO off), `-trimpath`, with the commit time as build
time and as every archive entry's time: the same tag gives byte-identical
archives. `openctem-migrate` is built from the tree; Caddy (with layer4) and
swag are built at the versions their Dockerfiles pin. Release then writes an SPDX SBOM per archive
(syft), `checksums-sha256.txt` over archives and SBOMs, signs it keyless
(`checksums-sha256.txt.sigstore.json`, identity
`.github/workflows/release.yml@refs/tags/vX.Y.Z`) and attests SLSA build
provenance for every archive (`gh attestation verify <archive> --owner openctemio`).
Install guide: [binary-install.md](../deployment/binary-install.md).

Docker Publish adds, on a production release, the offline image bundle: one
`openctem-image-<name>-<version>.oci.tar` per image (an OCI layout with the
multi-arch index and its signature and attestations, under the 2 GiB release
asset limit) and `openctem-images-<version>.txt` with its Sigstore bundle
([air-gapped.md](../deployment/air-gapped.md)).

## Local equivalents

From the repository root (see the root [`Makefile`](../../../Makefile), `make help`):

```bash
make setup       # go mod download (api), npm ci (web), make hooks
make hooks       # git config core.hooksPath .githooks
make lint        # make -C server lint-ci; web lint + type-check
make test        # go test (api), vitest (web)
make build       # go build (api), next build (web)
make check       # OpenAPI contract + generated web types
make allinone    # build openctem-server:local, openctem-web:local, openctem:local
make api-<t>     # any server/Makefile target, e.g. make api-swagger
make web-<s>     # any web npm script, e.g. make web-format
```

The git hooks in [`.githooks/`](../../../.githooks/) run on commit: `pre-commit`
type-checks and lint-stages `web/` when web files are staged and runs `gofmt` on
staged Go files; `commit-msg` rejects AI attribution lines (the same script CI runs, `check-attribution.sh`).
`pre-push` runs `scripts/precheck.sh --verify`. It works in a linked git worktree
too: the hook unsets the `GIT_DIR` git exports there, so `golangci-lint
--new-from-rev` diffs against the base and lints only new code. `make lint-new`
gives each run its own `TMPDIR`, so parallel lint runs do not share a lock file
(`.github/scripts/pre-push-worktree.test.sh` is the self-test).

`make precheck` runs every step on its own (gofmt, `lint-ci`, and for web prettier,
eslint, `tsc`, the palette, page anatomy, separator and copy gates, the sorted catalogs and, when a file under
`web/e2e/` changed, the area tags of the browser tests) and records its exit status:
one failing step prints `precheck: FAILED: <step>`, the other steps still run,
and the run ends with `precheck: failed` and a non-zero exit, never `precheck: ok`
(`.github/scripts/precheck.test.sh` is the self-test). A step skipped on purpose, such
as web checks for a change with no web files, still skips quietly.

`lint-ci` gets the branch's merge base with the base branch as `BASE_REF`, not
the base branch's tip: a pushed branch that is behind but merges cleanly is
checked as it is, and the base's tip would count lines the base changed since as
the branch's new code.

`lint-ci` also runs the guards that read the source (`make lint-guards`,
`server/scripts/lint-guards.sh`): the packages of `server/tools/lint` and the tests of
`server/tests/unit` that read files, so they fail before the push and not first in CI.
They take about two minutes. `go vet` runs first and alone, so the tree is compiled
once; staticcheck and the guards then run side by side. Each of the three prints its
output in one piece, and any failure fails `lint-ci`.
A guard that reads a generated file is left out; the output names it and how to run it.
A web change runs the vocabulary guards (`*-vocabulary.test.ts`,
`*-vocabulary-guard.test.tsx`) with the other repo-wide web guards.

The checks can run on a build host instead of the machine that pushes: set
`PRECHECK_REMOTE` to the build host's ssh alias. The sync with the base stays local;
[`scripts/precheck-remote.sh`](../../../scripts/precheck-remote.sh) sends the git
objects of `HEAD` and the base (`git send-pack` to a bare repository under
`~/work/precheck` there; no untracked file, environment or credential, agent
forwarding off), checks `HEAD` out in a clean per-branch clone with the base under the
same ref name, and runs `precheck.sh --checks` there: the same steps against the same
base, on exactly the commit being pushed. `web/node_modules` comes from one shared
`npm ci` per lock file. At most `PRECHECK_REMOTE_LANES` (default 2) checks run at once
on the build host. Its result is the result of the hook; when the build host cannot
run the checks (unreachable, transfer or setup failed) they run locally instead, never
skipped. `PRECHECK_LOCAL_LOCK=<file>` makes a local run hold an `flock` on that file, so
a machine that allows several pushes at once still runs one local lint at a time.

## Branch strategy

```
main     release branch; v* tags are cut here
develop  integration branch; every PR targets develop
  feature/…, fix/…, docs/…, chore/…
```

1. Branch from `develop`, open the PR against `develop`. One PR may change both
   `server/` and `web/`.
2. Every required check green, then **Merge when ready** (merge queue).
3. Merge with a merge commit or squash, never "rebase and merge" for branches
   that contain merges.
4. Release: **Release Train** builds `release/vX.Y.Z` from a green `develop`
   commit and opens the PR to `main`; **Release Publish** tags `vX.Y.Z` on the
   merge commit (RFC-037).

Dependabot ([`.github/dependabot.yml`](../../../.github/dependabot.yml)) opens PRs
against `develop`: gomod for `/api` (and monthly for the compat harness), npm for
`/web`, and one github-actions entry for the root workflows.

### The `next` integration branch

`next` is a long-lived branch for the redesigned web console and the server code
that exists only for it. It was cut from `develop`; it merges back into `develop`
once, as a whole, when the redesign is complete.

- **Pull requests into `next`** run exactly the checks a pull request into
  `develop` runs: every workflow's `pull_request.branches` and `push.branches`
  list names `next`, and the merge-queue workflows have no branch filter. Change
  detection, the route JavaScript budget (`Build`, merge queue), the request
  budget (E2E), the design gate and the release tooling checks work from the
  pull request's base or the queue's base, so they need no branch name. The
  required checks and the merge queue for `next` are repository settings the
  maintainer sets (the same eight checks as `develop`, plus `Design gate OK`).
- **A push to `next`** runs the same full tier as a push to `develop`. A commit
  the `next` merge queue already passed skips the heavy jobs
  (`.github/scripts/queue-verified.sh`), as on `develop`. CodeQL analyses both
  languages on every push to `next`, which keeps `next`'s code-scanning baseline;
  until `next` has an analysis of its own, `CodeQL OK` of a pull request into
  `next` compares with `develop`, which `next` was cut from
  (`.github/scripts/codeql-new-alerts.sh`). A red full E2E run on `next` opens or
  updates the issue labelled `e2e-regression-next`; a green one closes it.
- **Nothing is published or deployed from `next`.** Image builds push to the
  registry only for `develop` and `main` (a push to `next` builds locally); the
  CI image cache and the Go, lint and Next.js caches are written by `develop`
  only; releases start from `develop` (Release Train refuses any other ref) and
  publish from `main` and `v*` tags; the UAT deploy train follows `develop`.
- **No migrations on `next`.** Schema changes land on `develop`, additive only,
  so the old console keeps working on them and the final merge changes no
  schema (rollback is a revert of that merge). `API CI` step `No migrations on
  next` (`.github/scripts/check-next-no-migrations.sh`) fails a pull request
  into `next`, or a merge group for it, when a path under `server/migrations/`
  differs from `develop`'s version of it. Migrations that arrive with the sync
  pull request equal `develop`'s and pass.
- **Sync.** `develop` is merged into `next` by a pull request from a branch
  `sync/develop-into-next-YYYYMMDD` (cut from `next`, `origin/develop` merged in,
  conflicts resolved), daily while the redesign is active and within a day of
  every release. It goes through `next`'s merge queue like any pull request.
  Nobody pushes to `next` directly.
- **Final merge.** A pull request from `next` into `develop` with a merge commit,
  through `develop`'s merge queue, after a last sync.

## Secrets and settings

| Name | Kind | Used by |
|------|------|---------|
| `GITHUB_TOKEN` | built-in | GHCR push, release, SARIF upload |
| `DOCKERHUB_USERNAME`, `DOCKERHUB_TOKEN` | secret (optional) | authenticated base-image pulls; Docker Hub mirror when set |
| `SNYK_TOKEN` + `vars.ENABLE_SNYK` | secret + variable (optional) | Snyk jobs in API / Web Security |
| `RELEASE_TOKEN` | secret (recommended) | Release Train / Publish: pushes and PRs that start CI, the tag push that starts Docker Publish, the helm-charts PR. Fine-grained PAT or App token for `openctem`, `helm-charts`, `sdk-go`, `sensor`: Contents, Pull requests and Workflows read/write. Without it the release still works, with one extra click per PR and no helm-charts PR |
| `CLA_SIGNATURES_TOKEN` | organization secret (required for the `cla` check) | CLA: reads and updates the signature file. Fine-grained PAT, resource owner `openctemio`, repository `cla-signatures` only, Contents read/write |
| `vars.RELEASE_TRAIN_ANCHOR` | variable (optional) | The first train Monday (`YYYY-MM-DD`, default `2026-10-05`) |

The legacy `ui` GHCR package was created by `openctemio/ui`; this repository needs
**Write** in that package's "Manage Actions access" for the legacy copy to succeed
(without it the copy step warns and the release continues).

## Troubleshooting

- **A required check stays Pending.** Something added `on.paths` to a workflow
  that carries a required check, or dropped its `merge_group` trigger; gate the
  jobs through the `changes` job instead.
- **"Generated contract files are missing" / `api.types` not found.** The
  contract files are generated, not committed: `make generate` (or `make
  generate-docker`) at the root.
- **A merge conflicts on `swagger.yaml`, `api.types.ts` or
  `api-route-permissions.json`.** A branch from before these files left git:
  take the deletion (`git rm` the file) and regenerate locally.
- **golangci-lint reports issues you didn't touch.** The PR's base is stale; rebase
  on `develop` (lint diffs against `.github/scripts/effective-base.sh`).
- **govulncheck fails on every PR at once.** A new Go stdlib CVE: bump the
  `toolchain` directive in `server/go.mod` (CI follows it) and the `golang:` base
  image in `server/Dockerfile`.
- **Image not found after a tag.** Check the Docker Publish run; the tag must match
  `v<major>.<minor>.<patch>[-suffix]`. Images for v0.8.0 and earlier exist only
  under the legacy `api` / `ui` names.

### Per-job runner overrides

Two long jobs that need no database can be moved on their own, so a small
self-hosted pool takes real load without becoming the bottleneck for every
heavy job: `CI_RUNNER_CODEQL` (CodeQL `analyze`) and `CI_RUNNER_E2E_BUILD`
(Web E2E `build`, the e2e images). Set either to the runner label (for example
`openctem-ci`); it applies to merge groups, pushes and pull requests from this
repository, never to forks, and wins over `CI_RUNNER_MERGE`/`CI_RUNNER_HEAVY`.
Delete the variable to send the job back to GitHub-hosted runners.
