### Fixed: the console says what to do for a mail server or alert receiver on your own network

- A failed test e-mail keeps a server name that was not found (`host_not_found`) apart from a private address that is not open yet (`host_rejected`), and names the page where the address is opened. An alert webhook address is refused with the same two reasons (`ALERT_HOST_NOT_FOUND`, `ALERT_HOST_BLOCKED`). An organization's own mail settings still give one answer for both.
- "Test a destination" on Private networks suggests the one address (`/32`, or `/128` for IPv6) and no longer the whole `/24` or `/64` around it.
- Docs: server/docs/how-to/send-mail-without-online-smtp.md, server/docs/architecture/platform-settings.md, server/docs/deployment/docker.md
