### Fixed: console recovery codes work without security keys

- On a console without security keys (no `ADMIN_PUBLIC_URL` or `APP_URL`), "Generate recovery codes" failed with WEBAUTHN_UNAVAILABLE after the step-up, so a platform administrator could finish two-step setup with no way back in after losing the phone. Recovery codes are now a factor of their own: they are generated, counted and accepted at sign-in whether or not security keys are configured, and the second sign-in step offers a recovery code once the administrator holds unused ones. Security keys still need the console origin.
- Docs: server/docs/architecture/platform-console.md
