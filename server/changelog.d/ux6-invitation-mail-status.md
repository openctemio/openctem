### Fixed: "This server cannot send email" shown on servers that send it

- `GET /me/bootstrap` always answered `email_delivery: false`: it read the sign-in handler before that handler was built. It now reads the e-mail service directly, the same answer as `GET /auth/providers`. Pending invitations no longer tell the administrator to copy every link by hand on a server that mails them, and the invitation dialog no longer hedges with "When email is configured"; it says the invitation was emailed (the copy link stays when mail is really off).
- Docs: none (the documented behaviour, one e-mail capability answered by both endpoints, now holds; no doc described the defect)
