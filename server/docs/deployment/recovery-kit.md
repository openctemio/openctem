# Recovery kit (Docker Compose)

A database backup alone cannot be restored into a working installation. The
stored credentials (integrations, identity providers, two-factor secrets,
SMTP, AI and storage secrets) are encrypted with `APP_ENCRYPTION_KEY`, secret
findings are recognised with `FINGERPRINT_KEY`, every paired sensor trusts the
job signer's key and the platform's CA, and the off-host backups are encrypted
with `backup-secrets/cipher_pass`. None of these is in the database dump.

The **recovery kit** is one file that holds them, encrypted to a **recovery
passphrase** the administrator sets. It is made by the installer, as one step
of the install, and by `./openctem recovery-kit create` after any key change.

## What it holds

| Part in the kit | From | Why a restore needs it |
|---|---|---|
| `env/.env` | the deployment's `.env` | `APP_ENCRYPTION_KEY` (and `APP_ENCRYPTION_KEY_PREVIOUS` during a rotation), `FINGERPRINT_KEY`, the database and Redis passwords, `METRICS_TOKEN`, the sensor enrollment token, and every other setting |
| `signer-keys/` | the `signer-keys` volume | the job signer's key (and a root, if one is kept there); sensors refuse jobs signed by any other key |
| `gateway-ca/root.crt`, `root.key` | the `gateway-data` volume | the platform CA in TLS mode `internal`; sensors pin it. The gateway renews its intermediate by itself, so only the root is kept |
| `sensor-ca/sensor-ca.pem` | the `api-data` volume | the sensor mTLS CA (protocol v3 client certificates) |
| `secrets/` | the Ansible kit's secret files (`recovery-kit create -secrets-dir`) | the same keys and passwords, for installations that keep them as one file each instead of a `.env` |
| `backup-secrets/cipher_pass` | `backup-secrets/` | the key of the off-host backups (`docker-compose.backup.yml`); the installer creates it |
| `MANIFEST.json` | | the format, when and for which host and release it was made, the SHA-256 of every file, the names (not values) of the `.env` settings, a keyed check value of each encryption and fingerprint key, and the 6-character check code |

A part the installation does not use (no internal CA in TLS mode `acme`, for
example) is recorded as absent.

## How it is protected

- **age**, with a scrypt recipient (the passphrase): the same tool and format
  `backup.sh` uses for its archives. The kit is a standard age file, so
  `age -d kit.age | tar -x` opens it on any machine without OpenCTEM.
  The Ansible kit can instead encrypt it to an age public key
  (`-recipient age1...`); a post-quantum hybrid key is accepted as well.
- The archive is built in memory and streamed through age; no plaintext copy is
  written. The file is created with mode 0600 under a temporary name and
  renamed when complete, and an existing file is never overwritten.
- The passphrase is typed at the terminal without echo (twice), or read from
  the first line of a file for unattended installs. It goes to the
  `recovery-kit` container on stdin only: never on a command line, in the
  environment, in a log or on the screen. At least 12 characters.
- The `recovery-kit` service (`docker-compose.yml`, profile `tools`) runs from
  the API image with no network, a read-only file system, read-only mounts and
  one capability (`DAC_READ_SEARCH`, to read the other services' key files),
  and its container log is off. Nothing is sent anywhere.
- The 6-character check code is derived from the manifest. The installer shows
  it and asks the administrator to type it back; the restore drill shows the
  same code, so the kit on the shelf can be matched with the one confirmed.

Keep the kit **off the server** (an offline disk, a password manager) and the
passphrase **apart from it**. Whoever has both can read every stored credential
and sign jobs for every paired sensor.

## At install

`./install.sh` at a terminal asks, after the other questions:

```text
The recovery kit is one encrypted file with what a restore needs besides the
database: the encryption key and the other secrets of .env, the job signer's key
and the certificate authorities. A database backup cannot be restored without it.
Recovery passphrase (at least 12 characters; keep it apart from the kit):
The same passphrase again:
File for the recovery kit (keep it off this server) [/root/openctem-recovery-kit-ctem.example.com-20261208.age]:
Encrypt backups with this passphrase? If it is lost, they cannot be restored. y/N
```

The last question is about the backups `./backup.sh` makes, not the kit: Enter
leaves them unencrypted
([encrypting backups](backup-and-restore.md#encrypting-these-backups)).

Once the stack is healthy (the signer and gateway keys exist then) it writes
the kit, then:

```text
Recovery kit: /root/openctem-recovery-kit-ctem.example.com-20261208.age (mode 0600)
  Check code: K7Q2XM
  Copy it off this server now (an offline disk, a password manager) and keep
  the passphrase apart from it. Write the check code down with it: the restore
  drill (./openctem recovery-kit verify <kit>) shows the same code.
Type the check code to confirm you have stored the kit and the code:
```

The code is read the forgiving way (case, spaces and dashes ignored; `O` reads
as `0`, `I` and `L` as `1`). At a terminal the step cannot be skipped. A rerun
of the installer does not write a second kit (`.install-state`).

Unattended (`--yes`, no terminal):

```bash
./install.sh --yes --host ctem.example.com \
  --admin-email admin@example.com --backup-admin-email breakglass@example.com \
  --credentials-file /root/openctem-first-admin.txt \
  --recovery-kit-out /root/openctem-recovery-kit.age \
  --recovery-passphrase-file /root/recovery-passphrase.txt
```

`--recovery-kit-out` defaults to `~/openctem-recovery-kit-<host>-<date>.age`.
Delete the passphrase file once the passphrase is stored elsewhere. Without
`--recovery-passphrase-file` an unattended install writes no kit and nothing
secret in clear, and finishes with one warning in capitals naming the command
to run. `--recovery-kit-out` without the passphrase file is an error before
anything is changed.

A release whose image has no `recovery-kit` command (an older `--version`;
also v0.32.0 to v0.35.1, whose images were published without it) skips the
step and says what to back up by hand. After upgrading from one of them, write
the kit: `./openctem recovery-kit create`.

## After a key change: a new kit

A kit describes the keys at the time it was made. Make a new one after rotating
`APP_ENCRYPTION_KEY` ([runbook](encryption-key-rotation.md)), replacing the
job signer's key, restoring the gateway's CA, changing a password in `.env` or
creating `cipher_pass`:

```bash
cd server/deploy    # or the release bundle's directory
./openctem recovery-kit create [--out FILE] [--passphrase-file FILE]
```

The drill below says when a kit is out of date.

## Restore drill

```bash
./openctem recovery-kit verify /path/to/openctem-recovery-kit.age
```

It asks the passphrase (or `--passphrase-file`), opens the kit, checks every
file against the manifest, and compares each piece with this installation:
the encryption and fingerprint keys with `.env` and with the running API (by
their check values, read with `recovery-kit key-check` inside the API
container: no key is printed or compared in clear), the other secrets of
`.env` by name, and the signer key, CAs and `cipher_pass` with their volumes.

```text
recovery kit made 2026-12-08T10:15:02Z for ctem.example.com, release v0.32.0
check code: K7Q2XM
  PASS  kit contents             6 files, every checksum matches
  PASS  APP_ENCRYPTION_KEY       matches this host's .env and the running API
  PASS  FINGERPRINT_KEY          matches this host's .env and the running API
  PASS  other .env secrets       the same as this host's .env
  PASS  job signer key           matches this installation
  PASS  platform CA (gateway)    matches this installation
  PASS  sensor CA                matches this installation
  PASS  backup cipher_pass       matches this installation
result: PASS
```

Exit status 0 is a pass; 1 names the piece that is missing from the kit or
differs from the installation (make a new kit); 2 means the kit does not open
(wrong passphrase) or is damaged (changed or cut short: age authenticates
every chunk, and the manifest checksums every file). Run it after every new
kit and in the monthly backup drill. On a host where nothing is installed it
still opens the kit and lists what it holds.

## Restore on a new host

1. Unpack the release bundle and open the kit (it needs no `.env`):

   ```bash
   ./openctem recovery-kit extract /path/to/kit.age /root/kit-restore
   ```

   It verifies the API image's signature, then decrypts in a container with no
   network and writes the files into the new directory (0700). `age -d` and
   `tar -x` do the same by hand.
2. Copy `env/.env` to `server/deploy/.env` (mode 0600) and
   `backup-secrets/cipher_pass` to `server/deploy/backup-secrets/` (0700
   directory, 0600 file).
3. Restore the database and the volumes with `./backup.sh restore <dir> --yes`
   ([backup and restore](backup-and-restore.md)); without a `backup.sh`
   archive, restore the database your own way and put the key files into their
   volumes before the first start, each with its volume's owner:

   ```bash
   docker compose create      # makes the volumes, starts nothing
   project="$(docker compose config --format json | python3 -c 'import json,sys; print(json.load(sys.stdin)["name"])')"
   put() {   # put <volume> <directory of the kit> <directory in the volume>
     docker run --rm --network none --user 0:0 -v "${project}_$1:/to" -v "/root/kit-restore/$2:/from:ro" postgres:17 \
       sh -c 'mkdir -p "/to/$1" && cp /from/* "/to/$1/" && chown -R "$(stat -c %u:%g /to)" /to' sh "$3"
   }
   put signer-keys signer-keys .
   put gateway-data gateway-ca caddy/pki/authorities/local   # TLS mode internal
   put api-data sensor-ca sensor-ca                          # when the kit has it
   ```
4. Start (`docker compose up -d --wait`), then run the drill against the
   restored stack, and remove `/root/kit-restore`.

The release test does this on every tag before the release is published
([docs-path-e2e.md](../development/docs-path-e2e.md)).

## Not in this version

- The kit is made from today's keys; the planned keystore (one root key under
  which the installation keys are wrapped) will shrink it to that root.
- The console does not yet show whether a kit was confirmed.
- Kubernetes (Helm) and the all-in-one image do not write a kit yet: back up
  their secret and volumes as their guides say.

Key files: `server/internal/tools/recoverykit/` (the command),
`server/deploy/lib/recovery-kit.sh` (installer and `./openctem` steps),
the `recovery-kit` service in `server/deploy/docker-compose.yml`.
