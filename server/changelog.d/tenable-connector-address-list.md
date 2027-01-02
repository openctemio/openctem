### Changed: the bundled Tenable.sc connector refuses the host's addresses

- A new install lists the host's own addresses and local Docker networks in `TENABLE_CONNECTOR_DENY_EXTRA`, so the bundled connector refuses them as a Tenable.sc address.
- An existing `.env` is not changed. `./install.sh` warns when the list is empty and prints the line to add.
- If your Tenable.sc answers on one of these addresses, remove that entry.
- Docs: server/docs/architecture/tenable-sc-connector.md
