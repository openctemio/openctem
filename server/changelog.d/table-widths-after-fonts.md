### Fixed: list columns measure again once the web fonts load

- Columns measured before the web fonts loaded kept the wider fallback font's widths (a date column 20 px past its date, a title 100 px past its longest name), so the text next to them ended in an ellipsis for nothing. Every list now measures its columns again, once, when the fonts are ready.
- SLA policies list: the remediation windows are one line, the priority-class windows then "+5" with the severity windows.
- Docs: web/docs/ui-style-contract.md (column sizing, stability).
