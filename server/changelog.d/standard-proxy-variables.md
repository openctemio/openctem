### Fixed: A server's usual NO_PROXY settings no longer stop the start
- `HTTPS_PROXY` may leave out `http://`, and `NO_PROXY` entries such as `*`, `192.168.*`, `host:8443` or names with `_` are read as other tools read them. An entry that is not understood is skipped, logged and shown under Outbound connections. `OPENCTEM_EGRESS_PROXY` and `OPENCTEM_EGRESS_NO_PROXY` stay strict, and saving the console list now refuses an address range written with a dash.
- Docs: docs/architecture/outbound-requests.md
