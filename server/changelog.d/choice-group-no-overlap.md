### Fixed: a short-choice label no longer runs over the next option

- In a two-to-four-option choice (for example "Where the connector runs" in the Connect Tenable.sc dialog), a long label was drawn over the next option and the dialog scrolled sideways. Each option now fills its own column, and when a label does not fit its share of the row (a narrow dialog, a longer translation) the options stack, one row each, as on a phone. Applies to every such choice: the Tenable.sc connector placement, scan intensity, scan coverage, dynamic address ranges, CI signing keys, bulk dismiss and SLA policy scope.
- The cause was a page-wide text rule that centred a muted, centred box with auto side margins; it no longer applies to buttons, links, tabs, radios, menu items or table cells, so none of them shrinks to its text inside a grid any more.
- The Tenable.sc placement options are now "My own connector" and "This platform", with the detail in the hint under them.
- Docs: web/docs/ui-style-contract.md (Forms, "Short choice")
