### Changed: exposures from very old versions show on the Exposures page

- Rows left in the old table `exposures` are copied to the table the Exposures page reads, with their dates, state and the complete original record. Nothing had written or shown the old table for many versions, so most installations have nothing to copy.
- When two assets are merged, the old table is no longer updated. A later release removes it.
- **Upgrade note:** migration `copy_old_exposures` adds one exposure per old row (type "custom") and sends no alerts. The upgrade log says how many old rows it found, copied and left out, and why. If a row is neither copied nor explained, the migration stops and changes nothing.
- Docs: none (no page, setting or API changes)
