# Docs snippets of a release

Every command a reader copies from the public documentation (docs.openctem.io) comes from the
release itself. The release renders those commands with the code that renders them in the product
and attaches them as one signed archive; the docs site includes the files of that archive instead of
keeping its own copies, which used to drift from what the console prints.

## What the archive holds

`docs-snippets-vX.Y.Z.tar.gz` is attached to every GitHub Release, listed in
`checksums-sha256.txt` and covered by its keyless signature like every other archive
(`.github/workflows/release.yml`). It is built by `.github/scripts/release/build-dist.sh docs-snippets`
in the `Docs snippets` job of `.github/workflows/release-dist.yml`.

| Path | What it is | Produced by |
|---|---|---|
| `sensor/<variant>/<purpose>/<format>` | Every command of the console's **Add sensor** dialog | `server/cmd/render-snippets`, through the same handler the dialog calls (`POST /api/v1/sensors/install-templates`) and the shipped templates in `server/configs/sensor-products/` |
| `install/one-command.sh` | Download the signed Compose bundle, check the signature of the checksums (cosign in the container `install.sh` pins by digest) and the bundle's checksum, run `install.sh` | `server/cmd/render-snippets` (the cosign image is read from `server/deploy/lib/common.sh`) |
| `help/install.txt`, `help/setup.txt` | `install.sh --help`, `setup.sh --help` | `build-dist.sh` |
| `help/bootstrap-admin.txt` | `bootstrap-admin -h` | `build-dist.sh` |
| `help/sensor.txt` | `openctemio-sensor -h` of the sensor release `versions.yaml` names; left out when the build has no Docker or network | `build-dist.sh` |
| `ui-strings-en.json` | Every distinct English text of the web console (both apps share `web/src/lib/i18n/dictionaries/en`) | `server/cmd/render-snippets` |
| `index.json` | Schema `openctem.io/docs-snippets/v1`: version, time, the example values and the SHA-256 of every file | `server/cmd/render-snippets` |

Variants: `console` (the dialog created a pairing code; the command carries it), `host` (no code: the
sensor prints one) and `private-ca` (the platform uses its own certificate authority, as an install
on an IP address does: the command writes the CA and pins its root with `SENSOR_CA_SHA256`).
Purposes are the answers to "What will this sensor scan?": `internet`, `internal`,
`internal-pinned` (internal, pinned to the example range `10.20.0.0/16`) and `both`. Formats:
`docker.sh`, `compose.yaml`, `kubernetes.yaml`, `linux-service.sh`, `multi.sh` (several sensors on one
host) and `policy.yaml`.

Example values: the platform `https://openctem.example.com`, the pairing code `ABCD-2345`, and a
documentation-only root CA (`server/cmd/render-snippets/example-ca.pem`, no key exists for it). The
time in every file is the release commit's (`SOURCE_DATE_EPOCH`), so a tag always renders the same
bytes.

## Changing a template

A change to a file in `server/configs/sensor-products/` or to the install block changes the golden
files of `server/cmd/render-snippets` (`TestGolden`). Review the diff and update them:

```bash
cd server
GOWORK=off go test ./cmd/render-snippets -run Golden -update
```

`TestEveryCommand` checks every variant, purpose and format: shell parses (`bash -n`), YAML parses,
the private-network switch appears exactly for the internal purposes, the pairing code only in the
console variant, the CA and its pin only in the private-CA variant, and the hardening flags stay.

## How the docs use it

The docs repository fetches the archive of the release it documents, verifies the signature of
`checksums-sha256.txt` and the archive's checksum, and refuses to build on any failure. Its pages
include the files (`{% include generated/... %}`); its CI refuses a hand-written sensor `docker run`
block outside an include, and checks bold UI labels and flags on the first-day pages against
`ui-strings-en.json` and the help texts. See the docs repository's README.

Render locally:

```bash
cd server
GOWORK=off go run ./cmd/render-snippets -out /tmp/snippets -version dev -generated-at 2026-01-01T00:00:00Z
```
