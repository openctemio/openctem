### Fixed: page tabs stay in place when switching tabs

- On pages with route tabs (Attack surface, Scope, Scans, notification channels and the like) each tab has its own description. A one-line description on one tab and a two-line one on the next moved the tab strip by a line when switching. The description over route tabs now keeps two lines' height on screens from 640 px, so the strip stays put (Attack surface: it moved on 5 of 10 tabs at 1280 and 1440 px).
- Docs: web/docs/ui-style-contract.md (page anatomy, section tabs)
