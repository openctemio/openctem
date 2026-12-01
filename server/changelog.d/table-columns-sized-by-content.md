### Fixed: every list table sizes its columns to their content

- Every list table in the app and the platform console now sizes its columns from what they hold, as the asset, findings and vulnerability lists already did. Pages no longer set column widths in pixels: a column is as wide as its longest value, a long title gets the room the other columns do not need, and the room left over goes to the end of the row, after the row menu. A value ends in an ellipsis only while the table is really short of room.
- On a narrow screen, the optional columns of a list step aside in a fixed order (they stay under Display > Columns) instead of at pixel widths.
- Scans, Recent runs: the run marks and the success rate are one line that is never cut. When the column is narrow, the oldest runs step aside and the rate keeps its room; the tooltip still lists every run.
- Docs: web/docs/ui-style-contract.md (column sizing by content, column priority, cells are never cut bare).
