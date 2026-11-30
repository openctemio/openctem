### Fixed: list tables keep one row height, with no blank room between columns

- Assets, Labels column: the labels stay on one line. As many whole chips as the column holds, then "+N", which lists the rest. A long label ends in an ellipsis, with its full text in the tooltip and the accessible name. "Add label" is now a small icon button after the chips: it shows on row hover or keyboard focus, and always on a touch screen.
- Asset address lists, Names and Open ports columns: the same one-line fold.
- Two-line table cells (a name over its type, as on the external attack surface): the first line is one line with an ellipsis, so every row keeps the table's row height.
- Content-sized tables: no column grows wider than its content. The room left over goes to the end of the row, after the row menu, so the columns sit side by side with even gaps. A chip column asks for the width of all its chips, up to its cap.
- Toolbar: the Views button is as wide as its label, like Display. When a view is on, the button shows as pressed, and the view's name is in the title row. The "names hidden" and "provider addresses" notes moved from a row of their own into the title row, after the count.
- Layout checks: new detectors fail a table cell whose chips wrap, a row taller than its table's usual row, a chip cut at its cell's edge, and a content-sized column whose content uses under 40 % of its width.
- Docs: web/docs/ui-style-contract.md (column sizing, one-line chip rows).
