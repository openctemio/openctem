### Changed: Overview of the platform console lists more of what needs a look

- "Needs attention" also lists background jobs that stopped or reported errors, and sign-up bursts of the last 24 hours.
- Refused administrator actions are shown once, in that list, and no longer again as a number below it.
- `GET /api/v1/admin/overview` returns `security.signup_bursts_24h`.
- Docs: server/docs/architecture/platform-console.md
