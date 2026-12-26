### Fixed: keys are no longer mixed up with saved passwords

- The fields for a SIEM token, a notification channel's credential, a webhook secret, a Tenable.sc key, a storage key, a test credential and the platform console's e-mail, CAPTCHA, social sign-in, AI and alert settings are no longer password fields for the browser. It does not fill them with a saved sign-in and does not offer to save them.
- **Show value** hides the value again when the field or the page is left. A character that a typing method may have changed gives a warning with its position.
- Password fields of a person's own account are unchanged.
- Upgrade: no migration.
- Docs: web/docs/ui/secret-field.md
