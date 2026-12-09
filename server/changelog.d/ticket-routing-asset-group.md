### Fixed: Jira routing rules with an asset group condition now match

- A routing rule's `asset_group` condition (`config.ticketing.routing`) was read but never filled, so such a rule never matched and the finding's issue went to the default project. The finding's asset groups are now read (the tenant's own groups only), and a value matches a group by its id or its name, case-insensitively.
- Behaviour change: an organization that saved such a rule gets issues in the rule's project from now on.
- Docs: none (the routing reference in the architecture doc is updated; the console editor has no asset group field)
