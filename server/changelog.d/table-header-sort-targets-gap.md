### Fixed: table header sort buttons no longer run into each other

- A sortable column header's button reached 2 px past its cell into the next one, so a number or date header (aligned to the end of its column) and the header after it were drawn over each other, for example "Findings" and "Risk score" on asset groups, "Time" and "Action" on the audit log. The button now stays inside its cell on every table, leaving a gap between neighbouring headers.
- Docs: none (visual fix, no behaviour or setting changes)
