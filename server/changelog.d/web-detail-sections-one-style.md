### Fixed: finding and asset pages draw every section and label/value list one way

- A section shared by a drawer and a record's page now takes the page's look on the page: a flat block with its heading and a rule between blocks, and label/value rows whose values start at the same place as the properties rail. Before, the asset page's "How we found this" tab and the finding page's Details tab mixed drawer headings with icons, stacked fields and two other label/value layouts. A drawer keeps its own look, also when a page opens it.
- Finding page Remediation tab: the fact tiles (fix available, effort, remedy available…) are label/value rows; Recommendation, Definition of done, Auto-fix code, Remediation steps and References are flat sections, and their empty text is the shared empty state instead of dashed boxes and a card.
- Asset page: "Scan window" is a flat section like Risk and Next steps (it was a card); Risk and Next steps lose their drawer icons on the page. "How we found this" shows "Confidence 99%" instead of "Confidence 99% confidence".
- Docs: none (layout only; no setting or behaviour to document)
