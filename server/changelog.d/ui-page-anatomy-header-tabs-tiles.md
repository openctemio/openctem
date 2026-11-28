### Fixed: page header, tabs and headline numbers read right on every screen

- Page tabs keep the open tab in view on a phone: when the browser scrolls a tab row by itself (restoring or re-snapping it after the page changes), the row comes back to the open tab instead of showing the last tabs with the open one hidden behind the fade. A row the user swipes stays where it was put.
- Every page header action carries an icon, so on a phone it is a square icon button beside the title and a title such as "CI/CD integration" keeps one line ("Connect a CI provider", "Vulnerabilities on my assets").
- Headline numbers no longer highlight a tile with no meaning: the tile of the view a list opens on (its total) is pressed but not filled at rest, a tile is filled only while the filter it applies is on, and tiles that open a tab of the page leave the marking to the tab row (Compliance, Retests, Asset group, CTEM cycle, AI settings).
- A caption agrees with its count: CI/CD "Failing gate 0" now reads "no default-branch run failing" instead of "last default-branch run failed". The CTEM cycle Timeline tile opens the Charter tab that holds the dates, and the Compliance tiles are translated.
- Docs: web/docs/ui-style-contract.md
