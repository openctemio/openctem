# Workflow rules (branches, pushes, pull requests)

Full CI reference: `server/docs/development/ci-cd.md`. Procedures: the
`pr-checklist`, `merge-queue` and `release` skills.

## Spec first

- A feature or a behaviour change starts with a spec in `server/docs/specs/`,
  agreed by a maintainer before the feature code is written. When one is needed,
  and the template: `server/docs/specs/README.md`.
- The spec lands with the first PR. Each PR body names the requirements it
  delivers, and the spec lists the test for each one.
- When the work shows that the spec is wrong, change it in the same PR.
- Test first, on the server and the web, for features and fixes: one scenario
  or defect, a test that fails for the right reason, then the least code that
  passes. Show the failure in the PR (the test committed before the code, or the
  failing output). Never weaken or skip a test to get to green. Wording and
  layout are checked in the browser instead.

## Branches and commits

- Branch from the latest `origin/develop` (`git checkout -b <branch>
  origin/develop`; clones default to `main`) and open the PR with
  `gh pr create --base develop`. A PR into `main` comes only from
  `release/vX.Y.Z` or `hotfix/vX.Y.Z`.
- Never commit on or push to `develop`, `main` or `next` directly.
- Run `make hooks` once per clone: it installs the commit-msg, pre-commit and
  pre-push hooks and the i18n catalog merge driver.
- Stage explicit paths (`git add <path>`, `git add -u`), never `git add -A` or
  `git add .`; write logs and scratch output outside the checkout.
- Commit with your GitHub noreply address and sign off (`git commit -s`). No AI
  attribution trailers or footers.
- Small PRs, one concern each. Avoid stacks; if one is unavoidable, the child
  stays a draft until its parent merges.

## Before every push

- `make precheck` at the repository root: syncs with the PR's base (rebase
  before the first push; afterwards merge the base only on a real conflict or a
  needed change), then runs CI's lint and static gates. Run it right before the
  push, since others merge all the time.
- Delete `web/tsconfig.tsbuildinfo` before a push of web changes: a stale
  incremental cache can hide a broken import.
- Locally run only the fast gates and the tests of the packages and web areas
  you touched; CI runs the full suites. Reproduce a CI failure with the targeted
  test, fix it, push once.
- Never `--no-verify`.

## After the PR is open

- Never rebase or force-push an open PR: it drops review threads and the
  security acknowledgement. Bring it up to date by merging the base locally
  with your own identity. Never use `gh pr update-branch` or the web "Update
  branch" button: GitHub authors that merge commit with the account's primary
  e-mail, which then leaks into the public history.
- Resolve every review thread, bots included (CodeQL, Semgrep, eslint):
  fix at the root, reply, resolve. Unresolved bot threads block the queue.
- Never add or remove `security-ack` yourself; list your `security-sensitive`
  PRs for the maintainer.
- PRs land through the merge queue only (`merge-queue` skill): never
  `gh pr merge --admin`, never dequeue someone else's entry. On repositories
  without branch protection `gh pr merge --auto` merges at once, so wait for
  every check to conclude there.
- A flaky test is reproduced (`-count=200`, `--repeat-each=20`) and fixed or
  quarantined in `.github/quarantine.yml` with an issue, an owner and a fix date
  within 14 days. Security tests are never quarantined. Never re-run until green.

## Changelog

Each user-visible change adds one file `server/changelog.d/<slug>.md`:
`### <Category>: <title>`, bullets, and a `- Docs: <url or path>` or
`- Docs: none (<reason>)` line. Check with
`python3 server/scripts/changelog.py check --docs-base origin/develop`.
Never edit `server/CHANGELOG.md`.
