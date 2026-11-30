### Security: console credential actions on an account take a fresh step-up

- Copying a password-reset link, marking an email verified and resetting two-factor on a platform user (Console > Users, owner only) now take a fresh step-up: a new authenticator code or a security-key confirmation spent by that action. Before, they rode the five-minute step-up window another action had opened, although the API reference already described them as fresh.
- Docs: server/docs/architecture/platform-console.md (Accounts on a server that cannot send email), server/docs/architecture/authorization-matrix.md
