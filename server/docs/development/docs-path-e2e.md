# The first-day path of the docs as a test

The quickstart of the public documentation (docs.openctem.io) is run as a test: install, first
administrator, first organization and owner, scope, a sensor paired with the console's Add sensor
command, a first scan. A release whose documented first day fails is not published.

## What runs

`server/deploy/e2e/run.sh` (called by `.github/workflows/docs-path-e2e.yml`):

1. Three throwaway "hosts": fresh Ubuntu 24.04 containers on a private network of their own, each
   running its **own** Docker daemon (Docker-in-Docker, `server/deploy/e2e/host-prep.sh`: Docker
   Engine and Compose from the Ubuntu archive, as the docs require). The containers are privileged
   for their nested daemon only; no Docker socket is mounted anywhere, and the stack never uses the
   daemon of the machine running the test.
2. **Host A, install**: the one-command install block of the docs snippets
   (`install/one-command.sh`, rendered by `server/cmd/render-snippets`, see
   [docs-snippets.md](docs-snippets.md)), with only the unattended flags appended to `./install.sh`
   (`--yes --host --admin-email --backup-admin-email --no-sensor --credentials-file`). The console
   port stays on host A's loopback, as installed. The test opens it the way the installer's summary
   says, `https://localhost:8443` through a forward to that port (`forward.py`, for the SSH tunnel);
   its own address answers there too, and another host name gets 421. The first
   platform administrator comes from the installer's `bootstrap-admin` step through
   `--credentials-file`, as automation does today (a first-run setup link will replace it; the hook
   is `first_admin()` in `firstday.py`).
3. **The API, as the console and the app call it** (`server/deploy/e2e/firstday.py`, Python
   standard library only): the console sign-in with the temporary password, the authenticator
   enrolment and the forced password change; **Elevate**; the first organization with its owner
   (the same request is refused without its CSRF token and from another origin);
   the owner's set-password link, sign-in and authenticator; a scope entry for host B; the Add sensor
   dialog (a pairing code, then `POST /api/v1/sensors/install-templates` for "Internal networks").
4. **Host B, the sensor**: the command the API rendered, pasted as is (`bash`, as root). The test
   reads the fingerprint the host prints, picks it among the three the console shows, and approves
   with the owner's authenticator code (step-up), the host's network as "Networks it scans", and
   trust at approval when the console offers it (otherwise Trust afterwards).
5. **First scan**: the Web workflow against a one-page HTTP server on host B, run now. Its
   vulnerability templates are limited to one tag, so the scan takes minutes less; the
   nightly run (`E2E_FULL_TEMPLATES=1`) scans with the whole library. The report has the seconds of
   each step.
6. **Host C, the one-line command**: the `docker run … | sh` command of Add sensor, pasted on a
   host without the sensor, once with Docker's classic image store and once with the containerd
   store: the code it shows is looked up and approved, and the sensor comes online. A sensor release
   listed in `ONE_LINE_CLASSIC_GAP` may miss its image on the classic store (a warning).
7. **The recovery kit** (`server/deploy/e2e/recovery.sh`): the installer wrote it
   (`--recovery-kit-out`). The drill passes; then `.env`, `backup-secrets/` and every volume but
   the database are deleted on host A and restored from the kit as
   [the guide](../deployment/recovery-kit.md#restore-on-a-new-host) shows. The administrator signs in
   with the same authenticator, whose secret is stored encrypted (so the restored key reads a stored
   credential), and the paired sensor, which pins the platform's CA and the job signer, reports
   again. Not run with the images of v0.35.1 and before, which have no `recovery-kit` command.

Assertions: install under 5 minutes, sensor online under 3 minutes from the paste, the run
`completed` or `partial` with only expected reasons (a tool the image does not ship, a TLS probe
of the plain-HTTP target), at least one asset. On a tag the docs snippet
`sensor/private-ca/internal/docker.sh`, with the run's values put back to the example values, must
equal the console's command byte for byte (both come from the tag's tree); on a branch a
difference is a warning, because the running images are the newest published release.

The timings and checks go to `first-day-<ref>.json` (schema `openctem.io/first-day/v1`): a job
artifact, the job summary, and on a tag a release asset listed in the signed
`checksums-sha256.txt`.

## When it runs

| Trigger | What is tested | Effect |
|---|---|---|
| Release tag (`release.yml` calls it) | the tag's own `openctem-compose` and `docs-snippets` archives (this run's `dist-*` artifacts) and the tag's images (it waits for `docker-publish.yml` to publish them and, with `server/deploy/e2e/wait-signed.sh`, until each verifies with cosign as the installer checks it, for up to 40 minutes) | **Gate**: `Create Release` needs it; a failure leaves the tag without a GitHub Release, feed or docs rebuild |
| Nightly on `develop` | the bundle and snippets built from `develop`, the newest release's images | report |
| Pull request touching `server/deploy/**`, `server/configs/sensor-products/**`, `server/cmd/render-snippets/**` | the same from the PR's tree | report only (not a required check) |
| By hand (`mode: release`) | a published release exactly as the docs give it, signature check included | report |

On a branch the downloaded bundle is the one built from the tree, served from the runner; the block
runs unchanged except that the step that checks the signature of `checksums-sha256.txt` is left out
(an unsigned build has none). The checksum step stays. On a tag the archives are not signed yet
either (`Create Release` signs them after this job); the release job verifies its own signature.

## The test of the test

`server/deploy/e2e/selftest.sh` runs first in the workflow, without Docker, in seconds:
`firstday_test.py` checks the install block transform and the command checks on snippets rendered
from the tree, and a deliberate break must fail: a test-only copy of the sensor templates with
`.PairingCode` renamed cannot be rendered, and a copy with `SENSOR_PAIRING_CODE=` renamed in the
command renders but is refused by the command check the run applies before it pastes the command on
host B.

## Run it locally

```bash
VERSION=v0.31.2 OUT_DIR=/tmp/dist bash .github/scripts/release/build-dist.sh compose docs-snippets
bash server/deploy/e2e/run.sh --mode local --dist /tmp/dist --version v0.31.2 --out /tmp/first-day.json
```

Needs Docker (privileged containers), python3, about 9 GB of disk for the three hosts' images and
12 GB of memory. Everything it creates carries the label `openctem-e2e=<id>` and is removed at the
end (`--keep` leaves the hosts for debugging; `run.sh --cleanup <id>` removes them).

## Security

- No secret is needed: the administrators, the owner, their passwords and authenticator secrets are
  generated per run, kept in a `0700` directory removed at the end, and masked in the job log.
- The workflow has `contents: read` only, pins every action by commit, runs no
  `pull_request_target`, and passes no secret to pull request runs.
- The privileged containers are the throwaway hosts themselves; the runner is single use.
