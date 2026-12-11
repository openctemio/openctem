### Fixed: pickers list people only, cancelling a task dialog keeps the selection, a new campaign opens

- Pickers that add a person (team member, role member, campaign team, task owner, asset owner) no longer offer service accounts, whose made-up addresses cannot sign in; a test lists the pickers.
- Vulnerabilities: cancelling "Create a task from a query" keeps the rows the person selected.
- Pentest: after "Campaign created" the new campaign's page opens.
- Scope: the figures above the entries read "Assets in scope", "Assets excluded" and "Internet-facing assets no entry covers" (they count assets, not entries), and an exclusion without a reason says "Say why scans must skip it".
- Docs: none needed (no new behaviour of the API; the pickers use the existing `account=person` filter of the members list).
