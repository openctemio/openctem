### Fixed: the encryption key can be rotated on every installation

- `rekey` refused to rotate `APP_ENCRYPTION_KEY` (nothing was written) when the database held a rule source
  credential, a scan proxy sign-in, a bug bounty program token, an SSO change that waits for approval or an invitation
  e-mail not sent yet. It now re-encrypts all five.
- Docs: server/docs/deployment/encryption-key-rotation.md
