### Fixed: connect Tenable.sc with one command

- The Tenable.sc connector dialog gives one `docker run` command with the platform address, a pairing code and the image version filled in, and approves the connector in the same dialog. People without `sensors:pair` are told to ask a sensor manager.
- "This platform" says what to do when it is not available, and stays selectable while the connector is only offline (the sync runs when it is back).
- The connection card says "Runs on this platform" or "Runs on {sensor}".
- Docs: server/docs/architecture/tenable-sc-connector.md
