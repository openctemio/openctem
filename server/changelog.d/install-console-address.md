### Fixed: the platform console opens through an SSH tunnel

- `https://localhost:8443` now opens the console through `ssh -L 8443:127.0.0.1:8443 you@server`, as the guides say, in the TLS modes `internal`, `acme` and `files` and for an install by IP address. Sign in there with an authenticator code: security keys belong to the console's own address.
- The console answers its own name and `localhost` only. Any other host name gets a short message (421) instead of an empty page.
- The installer's summary shows the tunnel command, or the console's address when the port is published. It says what a backup holds and which setting encrypts it. `setup.sh` no longer suggests a tunnel when the console port is not on loopback.
- Docs: https://docs.openctem.io/install/docker-compose/

### Changed: behind your own proxy, the console checks the host name

- This concerns installs with `OPENCTEM_TLS_MODE=http` and `OPENCTEM_ADMIN_SITE=port` only. Before you upgrade, check that the address administrators type is `OPENCTEM_HOSTNAME`, or set `OPENCTEM_ADMIN_PUBLIC_URL` to it (for example `https://console.example.com`). Any other name gets 421.
- Your proxy must pass that name on in `Host`. If it sends its own `Host`, let it add `X-Forwarded-Host` and list the proxy in `OPENCTEM_TRUSTED_PROXIES`.
- With neither name set the console answers every name, as before, and the gateway logs a warning that names the setting. Installs with `OPENCTEM_ADMIN_SITE=host` need no change.
- Docs: server/docs/deployment/docker.md
