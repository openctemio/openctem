### Fixed: a retried Jira create finds its issue even where the create screen has no Labels

- OpenCTEM marks each issue it creates so that a retry adopts it instead of opening a second one. The mark was searched by label only, and projects without Labels on the create screen get no label. Their issue description now ends with a short reference line, and the search looks for the label or that line. An issue is still adopted only when its hidden OpenCTEM marker names the same finding or task and connection.
- Check warns when a mapping sends no labels (the match is weaker) and when it sends neither labels nor a description (a lost answer can open a second issue).
- Docs: server/docs/architecture/ticketing-integration.md (duplicate-proof create)
