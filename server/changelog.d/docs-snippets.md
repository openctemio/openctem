### Added: every release carries the commands the docs show

- A new release archive, `docs-snippets-vX.Y.Z.tar.gz` (listed in `checksums-sha256.txt`, so signed with
  the other archives), holds the commands the public documentation includes: every command of the
  console's Add sensor dialog (Docker, Compose, Kubernetes, Linux service, several sensors on one host,
  for each answer to "What will this sensor scan?"), the one-command install of the Compose bundle,
  the help of `install.sh`, `setup.sh`, `bootstrap-admin` and the sensor, and the web console's English
  strings. They are rendered by the code that renders them in the product, so the docs no longer keep
  hand-written copies.
- The documented one-command install checks the signature with cosign in the container the installer
  already pins, so the host needs Docker only (no cosign on the host).
- Docs: https://docs.openctem.io/quickstart/ (the first-day pages include the archive) and server/docs/development/docs-snippets.md
