### Fixed: asking again for a password reset keeps the link already sent

- The reset link sent by e-mail is now stored apart from the link an administrator hands over and from invitation
  set-password links, so asking by e-mail replaces neither.
- For 15 minutes after a reset mail, asking again sends no new mail and the link already sent keeps working. A link a
  platform administrator sends from the console is sent at once.
- A completed reset ends every reset link of the account. A change of the e-mail address ends the mailed link.
- When a reset mail cannot be sent, the 15-minute wait does not start.
- Migration `20261231220000` adds three columns to `users`.
- Docs: server/docs/specs/sign-in-with-the-right-password.md
