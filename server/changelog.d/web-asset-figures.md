### Fixed: repository and asset figures read on one line

- Repository page, Overview: the five key figures use the shared metric strip (one baseline, red only for a positive problem count) instead of hand-made cards whose risk score sat lower than the counts and whose label "Critical/High" was English only. Critical and high, SLA overdue and Branches open their tab.
- The same page no longer lists the top five findings twice (the posture card repeated the "Critical and high severity findings" list below it), shows no "No description" placeholder, and says what a first scan does in plain words. On a phone the first-scan button sits under its text.
- Asset drawer, Risk: "Risk score" and "Open findings" start on one line (the open count sat 12 px lower).
- A test keeps key figures in the metric strip: a card with a big-number title fails it.
- Docs: none (layout and wording of existing pages; no behaviour or API change)
