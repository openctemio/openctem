### Added: the platform's outbound requests can go through a proxy

- Code hosts, AI providers, Jira, imports, webhooks and chat, sign-in providers, feeds and updates can now reach
  the internet through an operator proxy (`http`, `https` or `socks5`, optional sign-in), chosen per type of
  destination. Set it with `OPENCTEM_EGRESS_PROXY` / `OPENCTEM_EGRESS_NO_PROXY`; a console page follows.
- Every destination is still checked before the proxy sees it: blocked addresses and names that resolve into
  blocked ranges are refused, internal addresses the installation opened are reached directly, and a name the
  server cannot resolve goes to the proxy only for the platform's own destinations or a known public service.
  A name the server resolves is sent to the proxy as the checked address (the TLS name stays the same), so the
  proxy cannot resolve it again to an internal address. Every proxied request is a CONNECT tunnel, so the proxy
  must allow CONNECT to the destination's port (plain `http://` destinations included).
- E-mail (SMTP) is not proxied.
- Docs: server/docs/architecture/outbound-requests.md

### Behaviour change: `HTTPS_PROXY` and `NO_PROXY` are read

- When `OPENCTEM_EGRESS_PROXY` is not set, the API now routes its outbound requests through the standard
  `HTTPS_PROXY` (with `NO_PROXY`). An install that sets `HTTPS_PROXY` in the API container for another reason
  should check it, or set `NO_PROXY`. A malformed value stops the start.
- Docs: server/docs/configuration/environment-variables.md

### Deprecated: `OPENCTEM_HTTPSEC_FEED_PROXY`

- It still routes the feed and update fetchers when no other proxy is set; use `OPENCTEM_EGRESS_PROXY`.
  It now also accepts `socks5://`.
- Docs: server/docs/configuration/environment-variables.md
