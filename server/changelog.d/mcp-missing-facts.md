### Added: more facts of a finding and an asset for connected AI applications

- `get_finding` returns the closing reason, when and by which scanner the finding was last seen, CWE and CVSS.
- `get_asset` has the sections `owners` and `technologies`. Owners are teams and whether a person is the primary owner; people are not named.

### Behaviour change: what get_asset and explain_finding_priority send an outside application

- `get_asset`: ownership is in the section `owners`; the `overview` section has no `owner_ref` and no owner or contact properties. A client that reads them should use `owners`.
- `get_asset`: in the section `changes`, a change of the owner reference has `values_withheld` in place of the values, and a change made by hand has the source `manual` only.
- `explain_finding_priority` and the `priority` part of `get_finding` send only the computed reason, and for a priority set by hand that it was and when.
- The console and the REST API are not affected.
- Docs: server/docs/architecture/mcp-server.md, server/docs/specs/mcp-missing-facts.md
