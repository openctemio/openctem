### Behaviour change: the platform console binds to loopback by default

- Compose publishes the console port (`OPENCTEM_ADMIN_SITE=port`) on `127.0.0.1` by default instead of
  `GATEWAY_BIND`. Reach it with an SSH tunnel, or publish it on one private or VPN IPv4 address of the
  host with `OPENCTEM_ADMIN_BIND` (`setup.sh` and `install.sh --admin-bind <address>`).
- The gateway's console site accepts direct peers on its own Docker networks only when they are trusted
  proxies (`OPENCTEM_TRUSTED_PROXIES`), or the host itself while the console port is published on
  loopback. New setting `OPENCTEM_ADMIN_RELAY_DENY` (`auto` in a container: the container's own networks;
  `none`; or CIDRs). It warns about an IPv6 or every-interface console publish.
- The console site refuses requests forwarded by a proxy that is not a trusted proxy, in every TLS mode;
  TLS mode `http` without `OPENCTEM_TRUSTED_PROXIES` says so at start.
- The API has a matching setting, `ADMIN_DENY_PEER_CIDRS` (CIDRs or `auto`): console requests from a peer
  in it that is not in `SERVER_TRUSTED_PROXIES` get 403. Compose sets it to the stack network.
- **Upgrade note:** an install that reached the console on `<host>:8443` from a LAN or VPN must set
  `OPENCTEM_ADMIN_BIND=<that interface's IPv4 address>` in `.env`. Behind a proxy or load balancer, list
  it in `OPENCTEM_TRUSTED_PROXIES`. The all-in-one image published on loopback needs
  `-e OPENCTEM_ADMIN_BIND=127.0.0.1`.
- Docs: server/docs/deployment/docker.md#platform-console

### Added: verified upgrade with `install.sh --upgrade-from` and `--upgrade`

- `./install.sh --upgrade-from <current install directory>`, run in the new release's bundle directory,
  moves `.env` and the files the install created, verifies every release image's signature and pins its
  digest before starting, and once the stack is healthy removes `.env`, its backups, `certs/` and
  `backup-secrets/` from the old directory (an `UPGRADED.txt` names the new one). `./install.sh --upgrade`
  does the same in place for a git checkout at the new release tag. A lower release is refused.
- Docs: server/docs/deployment/docker.md (Upgrading)
