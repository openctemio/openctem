### Fixed: counts cover the whole list, not the page that was loaded

- **Pentest campaign, Scope.** Linked assets were looked up among the first 100 assets of the inventory and linked groups among the first 20, and the others were not shown. Every link is listed now, archived and out-of-scope assets too. One that was deleted or that the reader may not see is shown by its id, with the reason. All asset groups can be picked, not the first 20.
- **Asset groups to choose from** for a team scope rule, an asset, an API key or a filter: all of them, not the first 20.
- **ATT&CK coverage.** The percentage, the matrix and the figures came from the first 100 pentest findings and 50 simulations. The server counts all of them now.
- **Remediation task.** The number next to an asset counts every finding of the task on it, not only those already scrolled to.
- **Pentest finding, Activity** shows how many entries there are and loads the older ones. **Checklists** can name and link every finding of the campaign, not the first 100.
- **Asset, Findings.** When the asset carries no counts per severity, the server counts them, not the first 50 rows. **Members, Requests to join** says "200+" when the list is full.
- API (additive): `GET /pentest/findings/techniques` (`pentest:findings:read`, the findings of `GET /pentest/findings` for the same caller) and `GET /simulations/techniques` (`pentest:read`); `asset_findings` on the members of a remediation task.
- Docs: server/docs/architecture/remediation-tasks.md
