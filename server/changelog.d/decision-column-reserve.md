### Fixed: row buttons no longer drawn over the cell before them

- A table's row controls (the row menu column and a queue's decision buttons) now take their whole
  measured width before the other columns are fitted, with no cap. Before, two labelled buttons
  wider than the column's cap (Merge and Keep separate on Possible duplicates, Confirm close and
  Keep open on Ready to close) were held under their width when room was short, and the buttons
  covered the end of the cell before them with no ellipsis. The other columns now give way, or an
  optional column steps aside, instead.
- Docs: web/docs/ui-style-contract.md (column sizing by content)
