### Fixed: feeds through a relay sensor go on after the server clock ran ahead and was set back

- When the server clock ran hours ahead for a moment, the vulnerability feed and the version check through a relay sensor waited until the clock reached that time again. They now go on after one normal interval, and the API log says which rounds were corrected and by how much.
- Docs: server/docs/architecture/feed-transfer.md
