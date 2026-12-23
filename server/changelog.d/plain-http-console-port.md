### Fixed: the platform console stays reachable with the plain-HTTP gateway overlay

- `docker-compose.plain-http.yml` no longer drops the console port. It is published as in `docker-compose.yml` (`OPENCTEM_ADMIN_BIND`, loopback by default), so nothing is exposed more widely.

- Docs: server/docs/configuration/environment-variables.md (`OPENCTEM_ADMIN_BIND` and `OPENCTEM_ADMIN_PORT`)
