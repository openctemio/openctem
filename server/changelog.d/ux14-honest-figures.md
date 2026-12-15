### Fixed: figures and states that contradicted each other on approvals, maturity, MCP and source code connections

- API: a group exception made from a bulk dismissal is named after its own members ("1 finding"), not the whole selection, so its name agrees with its Findings count; the group exceptions list and read now carry `requested_by_name` (named only while the requester is a current member of the organization, as on the finding requests list).
- Console: the Group exceptions tab has a Requester column, shared with the Finding requests tab.
- API: CTEM maturity no longer scores Resolution throughput when a cycle opened and resolved nothing (0 of 0 is no sample), so such a cycle reads "cannot be computed yet" instead of a failing 0/100; new detail code `no_findings_moved`.
- Console: while MCP is turned off, Test connection says the server refuses every request and the Generate key dialog says the key is refused until an owner turns MCP on.
- Console: Sync repositories is offered disabled, with the fix, on a source code connection in Error in the connections table too (as on its card); the sync dialog shows a refusal once, with no extra toast and no Retry that cannot help.
- Console: an access request names each unknown permission once by its own name instead of repeating "Other access".
- Docs: none (correctness fixes of existing pages; the new response field is in the generated API reference)
