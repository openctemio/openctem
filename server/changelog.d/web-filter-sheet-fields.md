### Fixed: list filters on a phone show once and fill the Filters sheet

- In the Filters sheet a status or kind filter is now a full-width field: its
  name and value at the start, the arrow and the clear button at the end. The
  clear button no longer floats in the middle of the field.
- While the Filters sheet is open, the filters under the Filters button are no
  longer drawn a second time behind it; nothing in the list header moves when
  the sheet opens or closes.
- On/off filters (CI pipelines: Has overrides and Show inactive; tools: Show
  full catalog; web surface: Sensitive only) are filter buttons after the
  search instead of switches beside it, so a phone keeps them in the Filters
  sheet and counts them on the Filters button. Selects in list toolbars are
  filter tokens too, so they are counted and stay visible while they filter.
- Docs: web/docs/ui-style-contract.md
