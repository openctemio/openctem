### Fixed: a desktop tab row that does not fit says so

- A page's tab row that is wider than its place (an asset's nine tabs beside the sidebar) first drops its icons;
  if it still does not fit, a mouse or trackpad shows a chevron button at each edge that hides tabs, and the
  current tab stays in view. Before, the first tab could show as a clipped "rview" with only a faint fade.
- On touch the row stays one swipeable line with an edge fade.
- The layout check reports a desktop tab row cut with no button, and list or tree rows that end in two bare
  numbers with no column header naming them (report only for now).
- Docs: web/docs/ui-style-contract.md
