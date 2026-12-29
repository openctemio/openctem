### Fixed: setting up two-factor sign-in no longer swaps the QR code

- The QR code stays the same in the same browser until the setup is finished, for 15 minutes after it was last shown. Before, a reload, a phone browser loading the page again, or a sign-in step that expired after 5 minutes made a new code, and the entry already in the authenticator app never matched. This covers the setup at sign-in, on the account page, the replacement of an authenticator, and the platform console.
- Another browser always gets another code, so knowing a password never shows the secret somebody else is setting up. The first code must be entered within an hour.
- After a wrong code the message says which entry of the app to use.
- On a touch screen the setup has an "Open in authenticator app" button.
- `POST /users/me/2fa/enable` and `POST /me/2fa/replacement/complete` answer a wrong code with `400 MFA_CODE_INVALID` instead of a general `400`.
- Docs: server/docs/architecture/user-two-factor-authentication.md, server/docs/specs/authenticator-setup-keeps-its-code.md
