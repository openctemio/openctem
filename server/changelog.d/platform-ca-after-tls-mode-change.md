### Fixed: sensors pair after the certificate is changed from the built-in one

- An installation that moved from the built-in certificate (TLS mode `internal`) to its own certificate or to Let's Encrypt no longer names the old built-in root to sensors. Before, a new sensor or feed relay refused to pair (`pairing_answer_unsigned`).
- The gateway lists the SHA-256 of its own root in `ca/platform-ca-exclude.sha256` outside TLS mode `internal` and removes the list in mode `internal`. The API leaves the listed certificate out; your own CA certificate in the same file is still used.
- Upgrade: recreate the gateway and the API (`docker compose up -d` after the new bundle is in place). Nothing to set.
- Docs: server/docs/how-to/sensors-behind-a-private-ca.md, server/docs/architecture/sensors.md
