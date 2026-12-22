# Versioning and releases

How OpenCTEM is versioned and released. The decisions and their reasons are in
[RFC-037](../rfcs/RFC-037-versioning-and-release-train.md); this page is the
working reference.

## The rule in five lines

1. The platform version is the `vX.Y.Z` tag on `main`. API and web share it.
2. Every component reports `version`, `commit` and `channel`
   (`release` | `rc` | `dev`). Dev builds are `<highest tag>-dev+<sha8>`.
3. No version of the platform is committed on `develop`. The tag is the only
   source: images and binaries take it from the build (ldflags), a tag's
   checkout installs it from `server/deploy/VERSION` (written on the release
   branch only). Component defaults (sensor, SDK, CI runner) live in
   `versions.yaml`, copied by `.github/scripts/release/sync-versions.sh`;
   `web/package.json` stays `0.0.0`.
4. A release train leaves every other Monday; security and critical fixes
   ship at once as patch releases.
5. The version is proposed from conventional commits and confirmed by the
   owner pressing Run.

## Where the version comes from

| Place | Source |
|---|---|
| Release images, binaries (`GET /api/v1/version`, `-version`, web `/api/version`) | the tag, passed to the build (`-ldflags`, `NEXT_PUBLIC_APP_VERSION`) |
| Dev builds | `<highest tag>-dev+<sha8>` |
| Compose stack (`server/deploy`) | `OPENCTEM_VERSION` in `.env`, required: the compose files have no default (`${OPENCTEM_VERSION:?...}`). `setup.sh` writes it from `--version`, else `server/deploy/VERSION`, else the exact tag checked out; a branch checkout without `--version` is refused |
| `server/deploy/VERSION` | one line `vX.Y.Z`, written by `cut-release.sh` on `release/vX.Y.Z` only. It reaches `main` and the tag, never `develop` |
| Content catalog compatibility, `content-bundle -platform` default | `versions.PlatformRelease()`: the `vX.Y.Z` core of the running build's version |
| Air-gapped bundles | `@VERSION@` filled by the release build; images pinned by digest |
| Helm chart | `appVersion` in `openctemio/helm-charts`, bumped by the Release Publish follow-up |

So a release is: one commit on the release branch (the `VERSION` file), the
tag, and a merge of `main` back into `develop` (every release) that makes the
tag reachable. For a train it changes no file; for a hotfix it brings any fix
that never reached `develop` (picked from an open PR, or adapted while
backporting) instead of dropping it. Nothing about the version is
committed to `develop`, so no per-release "bump" PR exists.

## versions.yaml

```yaml
sensor:   { latest: v0.6.4, min: "" }  # install snippets + "update available" / "unsupported"
sdk:      { latest: v0.14.0, min: "" } # "outdated" / "SDK below minimum"
ci:       { latest: v0.3.0, min: "" }  # the console's CI pipeline snippets
```

(The file itself uses block style; the scripts read two-level `key: value`
lines without a YAML library.) It holds the compatibility floors and the
built-in "latest" of the components that release on their own lines. It has no
`platform` or `chart` section (the check refuses them).

To change a default: edit `versions.yaml`, run
`.github/scripts/release/sync-versions.sh`, commit both. The **Version
consistency** check (`sync-versions.sh --check`, workflow Release Tooling)
fails a PR whose defaults disagree with the file, whose `web/package.json` is
not `0.0.0`, or whose `server/deploy/VERSION` names a version newer than any tag.
On `release/vX.Y.Z` (and on `main` right after it merges) it runs with
`--release vX.Y.Z` instead: `server/deploy/VERSION` must be exactly `vX.Y.Z`.

| Consumer | Field |
|---|---|
| `server/internal/versions/versions.yaml`: the API's embedded copy, byte for byte (`go:embed` cannot reach outside the `server/` module); every Go default reads it | all |
| `server/deploy/docker-compose.sensor.yml` and `docker-compose.relay-sensor.yml` `SENSOR_VERSION` default | sensor.latest |
| `server/deploy/docker-compose.tenable-connector.yml` `TENABLE_CONNECTOR_VERSION` default | connector-tenable.latest |
| `web/src/features/ci-runners/lib/ci.ts` `CI_RELEASE_FALLBACK` | ci.latest (the console uses it only when the API names no CI runner release) |

The check also reads every `server/deploy/docker-compose*.yml`: a fixed default
version of a product's image that is not that product's `latest` fails, also in
a file that is not in the table.

No Go file holds a version, so bumping a sensor product, the SDK or the CI
runner changes `versions.yaml`, its embedded copy and these compose defaults only (a shell test runs
the bump on a fixture and checks the changed files).

Nobody bumps a `latest` by hand or by a pull request: when a train is cut,
`cut-release.sh` moves each component's `latest` forward to its newest
published release (`refresh-latest.sh`) in the version commit, and running
instances learn newer releases from the signed release feed
([version-check.md](version-check.md#component-releases)). A `min` changes
only with a protocol change, by hand. The release preflight reports a stale
`latest` and blocks only on a `latest` or `min` that is not a published
release.

## Proposed version

`next-version.sh` reads the commits on `develop` that are not reachable from
the last tag (nor from `ui/<last tag>`, the imported web history):

| Strongest change | Before 1.0.0 | From 1.0.0 |
|---|---|---|
| `type!:` subject or `BREAKING CHANGE:` footer | minor | major |
| `feat` | minor | minor |
| anything else | patch | patch |

"Last tag" is the highest `vX.Y.Z` by version sort, never `git describe`.

## Running a release

1. On a train Monday, the issue **Release train vX.Y.Z** (label
   `release-train`) shows the proposal, the develop commit the train would
   take and a changelog preview.
2. **Actions › Release Train › Run workflow.** Until a release has brought
   the workflow to `main`, choose "Use workflow from: develop".
   - `dry_run` (default on): plan only. The run summary shows the version,
     the commit and the changelog; the release branch is built locally to
     prove it can be.
   - `version`: override the proposal (must be greater than the last tag).
   - `sha`: release a specific develop commit (its required checks must be
     green).
3. With `dry_run` off, the workflow pushes `release/vX.Y.Z` (the develop
   commit, one commit writing `server/deploy/VERSION` = `vX.Y.Z`, and a
   `merge -s ours` commit recording `main` as a parent) and
   opens the PR into `main`, queued for the merge queue. Without
   `RELEASE_TOKEN`, open the PR from the link in the run summary.
4. When the merge queue merges it, **Release Publish** tags `vX.Y.Z` on the
   merge commit (only if `main`'s tree equals the release branch's and its
   `server/deploy/VERSION` says `vX.Y.Z`), which
   publishes the images (Docker Publish) and the GitHub Release (notes with
   `@mentions` escaped and emails dropped).
5. Merge the follow-up PRs it opens:
   - `develop` (every release): `main` merged back with a real merge (the
     tag becomes reachable; `server/deploy/VERSION` and changelog fragments
     `develop` already folded are not carried). It auto-merges when it changes
     no file; one that brings fixes to `develop` waits for a review. When the
     merge conflicts, an issue lists the files and the `main` commits `develop`
     lacks, and the back-merge is done by hand. Merge it with the queue, never
     squash;
   - `helm-charts`: `appVersion` and the chart version.
6. If the release needs release notes or an upgrade page, write it in
   `openctemio/docs`.

### Signing and verification

```mermaid
sequenceDiagram
    autonumber
    participant T as Tag vX.Y.Z on main
    box GitHub Actions (OIDC issuer token.actions.githubusercontent.com)
    participant DP as docker-publish.yml
    participant RL as release.yml, release-dist.yml
    end
    participant SG as Sigstore (Fulcio, Rekor)
    participant R as ghcr.io and the GitHub Release
    participant OP as Operator, Ansible signatures.yml, airgap mirror-images.sh
    T->>DP: build api, web, console, openctem, gateway, migrations, seed
    DP->>SG: keyless certificate for docker-publish.yml@refs/tags/vX.Y.Z
    DP->>R: cosign sign digest, SLSA provenance, SPDX SBOM attestation
    DP->>R: offline-bundle OCI archives with referrers, openctem-images-vX.Y.Z.txt + .sigstore.json
    T->>RL: binary archives, per-archive SBOM, checksums-sha256.txt
    RL->>R: cosign sign-blob bundle (verified at once), provenance
    OP->>R: pull by digest
    OP->>OP: cosign verify - identity .../docker-publish.yml@refs/tags/vX.Y.Z, issuer GitHub
    alt any check fails
        OP->>OP: stop before compose pull or registry push
    end
```

| Artifact | Signature | Verified automatically by |
|---|---|---|
| The seven images above | cosign keyless, provenance, SBOM attestation | Ansible `roles/openctem/tasks/signatures.yml` before pull (api, web, gateway, migrations, console); `server/deploy/install.sh` before pull (every release image of the compose file set, the bundled sensor against the sensor release's identity), then the pulled digest is compared with the verified one; `deploy/airgap/mirror-images.sh` before and after the copy |
| Binary archives | via the signed `checksums-sha256.txt` | `image-kit/unpack.sh` |
| Compose bundle `openctem-compose-vX.Y.Z.tar.gz` | via the signed `checksums-sha256.txt` | the documented download step (`cosign verify-blob`, then `sha256sum -c`) before `install.sh` runs |
| `openctem-images-vX.Y.Z.txt` | sign-blob bundle | `mirror-images.sh bundle` |
| Release feed `openctem-releases.json` | sign-blob, re-signed every 6 h, valid 30 d | the API's update check ([signing keys](signing-keys.md)) |
| develop and PR images (`build-images.yml`) | provenance only, no cosign signature | none |
| Helm chart package, Ansible kit, compose files from a git checkout | not signed | none (the compose files in the bundle above are covered by the signed checksums) |

The Docker Hub copies are made with `crane copy` per tag; whether the
signature and attestation referrers travel with them is not verified, so
verify against ghcr.io. A `workflow_dispatch` build signs with a branch ref
and does not satisfy the tag identity.

### Hotfix

Merge the fix into `develop`, then run Release Train with `mode: hotfix` and
`cherry_picks: <develop SHA …>`. The release is the last tag's patch + 1,
built from the tag plus the cherry-picks plus the version commit. It has no
develop follow-up.

## Scripts

All under `.github/scripts/release/`, tested by `tests/run.sh` (CI: Release
scripts).

| Script | Does |
|---|---|
| `lib.sh` | version rules, bump kinds, `versions.yaml` get/set, the `VERSION` file path |
| `next-version.sh` | proposed version, counts, changelog preview |
| `changelog.sh` | grouped Markdown preview (breaking, security, features, fixes, performance, other) |
| `check-ci.sh` | required checks of a commit; newest green commit of a branch |
| `cut-release.sh` | builds `release/vX.Y.Z` (train or hotfix) with its `server/deploy/VERSION` commit, with the `-s ours` precondition per file |
| `tag-release.sh` | annotated tag after the tree and `server/deploy/VERSION` checks |
| `post-release.sh` | the develop follow-up branch: `main` merged back with a real merge, train or hotfix (exit 3 and the conflicting files when it conflicts) |
| `helm-bump.sh` | chart `appVersion` + version bump |
| `sync-versions.sh` | `versions.yaml` → consumers; `--check` for CI; `--release vX.Y.Z` on a release branch (checks `server/deploy/VERSION`) |
| `sanitize-notes.py` | escape `@mentions`, drop emails |

`server/scripts/release-branch.sh` is the older interactive equivalent of
`cut-release.sh`; prefer the workflow.

## Build identity today

- API: `GET /api/v1/version` (signed-in) → `{version, commit, build_time, channel}`,
  from ldflags (release images, `server/.air.toml` in the dev container) or the
  checkout's `.git`.
- Web: `GET /api/version` (signed-in), from `NEXT_PUBLIC_APP_VERSION` or `.git`.
- `/health` carries no version, on purpose.
