### Changed: CAPTCHA keys are checked before they are saved

- Settings, CAPTCHA in the console: a new secret key is checked with the CAPTCHA service before the reason is asked. A key the service does not know is refused at its field. When the service cannot be reached the page says so, and the key is saved only with "Save without the check"; the audit log keeps that it was not checked.
- API: `PUT /api/v1/admin/settings/captcha` answers 400 for a secret the service does not know and 409 `CAPTCHA_SECRET_UNCHECKED` when it could not be checked; `save_unchecked` saves it on purpose.
- Sign-in, registration and request access: when the security check cannot be loaded the page says so, what to do, and offers to load it again. Sign-in is still refused without the check.
- Docs: server/docs/architecture/platform-console.md
