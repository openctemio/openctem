### Fixed: the daily risk snapshot is stored under its UTC day

- The snapshot took its day from the server's local clock and counted "closed today" and the
  30-day time to fix from the database session's midnight. With a server or a database outside
  UTC, part of each day was stored under the wrong day or counted the wrong findings. Both now
  use one UTC day. Nothing changes for an installation that runs in UTC. Stored snapshots of
  earlier days are left as they are.
- Docs: none (figures are corrected; nothing to configure)
