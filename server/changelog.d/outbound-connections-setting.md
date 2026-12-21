### Added: Outbound connections in the platform console

- System > Outbound connections sets how the platform reaches outside services: the server settings, directly, or
  through a proxy (address, optional user and password). Advanced: a route per type of destination (code hosting,
  AI providers, ticketing, scanner and import APIs, webhooks and chat, sign-in providers, feeds and updates),
  more proxies, addresses reached directly, names the proxy may look up, and a CA certificate for a proxy that
  inspects TLS (trusted only on proxied connections).
- A Test per type sends one request through its route, with unsaved changes too, and says what to fix (DNS, proxy
  unreachable, proxy sign-in, refused, untrusted certificate). A saved password is used in a test only while
  the proxy keeps its saved address. The status list shows each type's route and its
  recent successes and failures on the answering server.
- Saving needs the platform owner network permission, a fresh step-up and a reason; it is audited critical
  (passwords recorded only as changed or not) and every administrator is told. Changes apply without a restart.
  Proxy passwords are encrypted with `APP_ENCRYPTION_KEY`, never shown again, and re-encrypted by `cmd/rekey`.
- Docs: server/docs/architecture/outbound-requests.md
