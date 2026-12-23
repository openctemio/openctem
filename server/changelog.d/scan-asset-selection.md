### Added: a scan can choose its targets by tag or filter

- A scan takes a rule, `asset_selection` on `POST /api/v1/scans` and `PUT /api/v1/scans/{id}`: for example every asset tagged `env:prod` except `decommissioned`. The rule is stored, not today's matches, so each run scans what matches then. No asset group is needed. In the scan form it is "By tag or filter" on the Targets step: it shows how many assets match while you write the rule.
- A run sees what the scan's owner can see. Someone who starts it with less access sends fewer assets and learns only how many were left out. Exclusions, scope, ownership and scan zones apply to every match as before.
- A run without a match is refused with `SELECTION_NO_MATCH` when the scan has no other target; the scan says since when it matches nothing. More than 20,000 matches are never scanned in part.
- Only the scan's owner, or someone who sees the whole organization, edits a scan with a rule. A scan approval covers the rule and its owner.
- Tags such a rule reads are governed: a person needs `scans:write` to change one. An import may still add a tag the rule includes, unless another rule closes it, and never one it excludes.
- An API key or an agent token can no longer change a tag once the rule of a scan reads it, as with every governed tag. An automation that sets such a tag has to send it as an import, or a person with `scans:write` changes it.
- After going back to an older version the rules are gone. A lost rule is written into the scan's description, and a scan that had only a rule is refused until it gets targets.
- Docs: server/docs/architecture/asset-selection.md, server/docs/architecture/scan-targets.md, server/docs/architecture/scan-approval.md, server/docs/architecture/asset-schema.md
