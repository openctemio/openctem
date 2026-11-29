### Fixed: every page header action keeps an icon, so it is an icon square on a phone

- Three page header buttons with only text (CI runs "CI/CD settings", dashboard editor "Save", the console's "Review" emergency session) now carry an icon, and shrink to an icon square below 640 px with the label as the accessible name. A new guard test (`page-header-actions-icon.test.ts`) fails when a text-only button is added to a page header's actions.
- Docs: none (visual fix; the rule is in web/docs/ui-style-contract.md)
