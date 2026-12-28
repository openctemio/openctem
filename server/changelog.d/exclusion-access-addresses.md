### Changed: changing an exclusion of a name counts the assets on its addresses

- An exclusion of one exact name also leaves out the dedicated addresses recorded for the name. A member who sees only part of the assets can now change, lift or remove such an exclusion only when they also see the assets on those addresses. Otherwise it needs someone with access to all assets.
- A Not ours or Retired exclusion that such a member adds waits for approval in the same case. They read that it also covers an address they cannot see.
- Changed rule: a member with limited data access can now take back an exclusion they asked for while it waits for approval. Before, only someone with access to all assets could. One that is or was in effect, and another person's request, stay closed to them. Taking it back is in the audit log.
- API: `hidden_address` on scope exclusions, on each result of a bulk add and in the bulk preview; `change_access` of an exclusion can be `own_pending`.
- Upgrade: no migration. Exclusions already in effect stay as they are.
- Docs: server/docs/how-to/mark-out-of-scope.md, server/docs/architecture/authorization-matrix.md
