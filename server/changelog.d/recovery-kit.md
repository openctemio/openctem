### Added: the recovery kit, one install step that keeps the keys a restore needs

- `install.sh` (Docker Compose) now writes a recovery kit once the stack is healthy: one file,
  encrypted with age to a recovery passphrase the administrator sets (typed twice, never echoed),
  holding what a restore needs besides the database dump: `.env` (`APP_ENCRYPTION_KEY`,
  `FINGERPRINT_KEY` and the other secrets), the job signer's key, the gateway's CA, the sensor CA
  and the off-host backup's `cipher_pass`. The file is mode 0600, outside the deploy directory by
  default (`~/openctem-recovery-kit-<host>-<date>.age`), never written over an existing file. The
  installer shows a 6-character check code and asks for it back; at a terminal the step cannot be
  skipped. The console never blocks sign-in over it.
- Unattended installs: `--recovery-kit-out <path>` and `--recovery-passphrase-file <file>` (first
  line). Without them an install with no terminal writes no kit, nothing secret in clear, and ends
  with one warning naming the command to run.
- `./openctem recovery-kit create` makes a new kit (after any key change), `verify <kit>` is the
  restore drill (opens the kit, checks every checksum, compares the encryption and fingerprint keys
  with `.env` and the running API by keyed check values, and the signer key, CAs and `cipher_pass`
  with their volumes; prints PASS or the piece that is missing or differs), and `extract <kit> <dir>`
  unpacks it on a new host. The kit is a standard age file (`age -d` opens it too).
- `install.sh` creates `backup-secrets/cipher_pass` (0600) when it is missing, so the off-host backup
  overlay no longer needs it made by hand.
- New operator command `recovery-kit` in the API image (a link to the server binary), run by the
  `recovery-kit` Compose service (profile `tools`: no network, read-only mounts, only
  `DAC_READ_SEARCH`, no container log). New dependency: `filippo.io/age`.
- **Upgrade note:** existing installs make their first kit with `./openctem recovery-kit create`
  (or by running `./install.sh` again at a terminal), and a new one after every key rotation.
- Docs: https://docs.openctem.io/operations/backup-restore/
