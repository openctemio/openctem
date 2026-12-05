---
name: release
description: Cut an OpenCTEM release or a hotfix from this repository - release train from develop, hotfix mode with cherry-picks, hand backports when a pick conflicts, migrations in a hotfix, signing and verification, the post-release back-merge, released.json and the docs and website sync. Use when asked to release, to prepare a hotfix, or to check that a published release is complete. Deploying to a particular installation is not part of this skill.
---

References (read the section you need, they are the source of truth):
- `server/docs/architecture/versioning-and-releases.md`: the version rule, `versions.yaml`, running a release,
  signing.
- `server/docs/operations/hotfix-and-incident-response.md`: severity, triage, containment, train or hotfix,
  migrations in a hotfix, release checklist, deploy, disclosure, post-incident review.
- `server/docs/development/ci-cd.md` "Releases" and "Branch strategy".

## The rule
One `vX.Y.Z` tag on `main` releases everything (server, web, console, all-in-one, gateway, migrations, seed
images) from one commit. Never tag by hand and never create a `ui/v*` tag. `develop` carries no version; the
release branch adds `server/deploy/VERSION`.

## Train (normal release)
1. `develop` green at the commit you release; no PR the maintainer marked as held for this release.
2. `gh workflow run release-train.yml -R openctemio/openctem --ref develop -f dry_run=true`; read the run
   summary (proposed version, notes preview from `server/changelog.d`).
3. Same with `-f dry_run=false`. The workflow builds `release/vX.Y.Z` and opens the PR into `main`.
4. The maintainer merges the release PR. Release Publish tags it, Docker Publish builds, signs and attests
   every image.

## Hotfix
1. The fix lands on `develop` first, through the queue, with its regression test. A fix for an undisclosed
   vulnerability is prepared in the advisory's private fork; public text never describes an unfixed
   vulnerability.
2. `gh workflow run release-train.yml -R openctemio/openctem --ref develop -f mode=hotfix
   -f cherry_picks="<merge sha> ..." -f dry_run=true`, then `dry_run=false`. Hotfix mode needs `main` unchanged
   since the last tag; the version is the last tag's patch + 1.
3. A pick that conflicts: branch `backport/vX.Y.Z-<slug>` from the last tag, `git cherry-pick -x <sha>`, resolve
   with the smallest change that keeps the fix and its test, run the touched tests, push the branch and pass
   that commit's sha in `cherry_picks`.
4. Migrations in a hotfix: avoid them. If unavoidable, additive and reversible only, expand-contract safe, and
   rehearsed on a restored production-sized copy. Never a drop, rename, type change or data rewrite.

## After the tag
- Wait for the signing job (it runs after the last image). Verify with cosign v3 (an older cosign also prints
  "no signatures found" for these images, which does not mean unsigned):
  `cosign verify ghcr.io/openctemio/openctem-server:vX.Y.Z --certificate-identity "https://github.com/openctemio/openctem/.github/workflows/docker-publish.yml@refs/tags/vX.Y.Z" --certificate-oidc-issuer https://token.actions.githubusercontent.com`
- The back-merge PR (`main` into `develop`) goes through the queue as a merge commit, never squashed. If it
  conflicts, resolve on `chore/post-release-vX.Y.Z`.
- `make -C server migrations-released`; if `server/migrations/released.json` changes, open that PR at once (a
  stale file fails every PR's static checks).
- Release notes: a `Security` section first when the release fixes one (advisory link once published,
  affected and fixed versions, upgrade instruction).
- Docs and website sync: openctemio/docs and openctemio/website get the new version, install and upgrade
  commands, image tags and the changed features and defaults. Document only what shipped. The release is
  finished when that PR merges.

## Deploying
Installations deploy a signed tag with their own tooling (the Helm chart, the Ansible kit, compose with
`setup.sh`). Before any deploy: verify the signature, rehearse migrations on a restored copy, check the diff
shows only the expected images and config, and know the rollback. Credentials, hosts and inventories of a
particular installation never go into this repository.
