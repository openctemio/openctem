### Fixed: Exposure chains shows targets on the internet without relationships

- Assets directly on the internet with a critical or known exploited finding are listed also when no relationships
  between assets are known. Before, the page said "No relationship data yet" and hid them.
- "No relationship data" now also applies when the only relationships are protection links or point to deleted assets.
- "Entry points" counts the places where the chains start, for administrators and members alike, so an administrator can
  see a lower number than before (`entry_points` in `GET /attack-surface/exposure-chains`). The separate count of chains
  is gone, as it always equalled the targets.
- In Vietnamese, known exploited findings on this page and on Attack paths are described as exploited in the wild.
- Docs: server/docs/architecture/attack-paths.md
