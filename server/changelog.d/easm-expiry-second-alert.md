### Added: a second alert a week before a domain or certificate expires

- An expiring domain or certificate is announced again when 7 days or less are left, also when it is in progress.
  Accepting it, or setting its severity by hand, keeps it quiet. It follows the same channels and hourly limit.
- **Upgrade note:** an open expiry that becomes high after the upgrade is announced; ones that are already high are not.
- Docs: server/docs/architecture/easm.md

### Fixed: a certificate exposure from a scan becomes high within 7 days of its date

- A later scan refreshed when the exposure was seen, not its severity, so it stayed medium until the certificate expired.
- Docs: server/docs/architecture/easm.md
