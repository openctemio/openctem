### Added: Keys and trust page in the platform console

- Settings > General > Keys and trust lists the installation's keys, certificates and signature roots in one place, read-only: the job signer's keys and root, the sensor CA, the platform CA, the pairing, content and template signing keys, the organizations' SAML certificates, the encryption and fingerprint keys and the keys derived from the encryption key. Each shows what it is for, where it comes from, its public key id or fingerprint, its expiry, a status (healthy, expires soon, expired, unknown) and how many sensors follow it. Keys that must never be rotated show a lock and the reason.
- New read-only route `GET /api/v1/admin/keys` (console session with `platform.settings.read`). It never returns key material or secret values. No migration, no upgrade step.
- Docs: server/docs/architecture/keys-and-trust.md
