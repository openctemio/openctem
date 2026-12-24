### Fixed: the platform console opens through an SSH tunnel

- `https://localhost:8443` now opens the console through `ssh -L 8443:127.0.0.1:8443 you@server`, as the guides say, in the TLS modes `internal`, `acme` and `files` and for an install by IP address. Sign in there with an authenticator code: security keys belong to the console's own address.
- The console answers its own name and `localhost` only. Any other host name gets a short message (421) instead of an empty page. Behind your own proxy (TLS mode `http`), the name must be `OPENCTEM_HOSTNAME` or the one in `OPENCTEM_ADMIN_PUBLIC_URL`, passed on in `Host`, or in `X-Forwarded-Host` by a trusted proxy.
- The installer's summary shows the tunnel command, or the console's address when the port is published. It says what a backup holds and which setting encrypts it. `setup.sh` no longer suggests a tunnel when the console port is not on loopback.
- Docs: https://docs.openctem.io/install/docker-compose/
