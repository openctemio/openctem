### Fixed: a short database fault during intake no longer drops held items or package lists

- Results held for review are stored before the report counts as done. If the database
  cannot take them for a moment, the report is run again instead of finishing without them.
  A rerun does not hold the same item twice.
- The same applies to an asset's package list: the report runs again instead of leaving the
  old list.
- A full review queue is reported as before.
- Docs: server/docs/architecture/sensor-result-binding.md
