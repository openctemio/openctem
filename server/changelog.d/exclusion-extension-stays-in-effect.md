### Changed: a later end date keeps a scope exclusion in effect

- Giving an exclusion that is in effect a later end date keeps it in effect in every scan approval mode, with no new approval. The change is audited with the old and the new end date, and the exclusion approvers and administrators get an in-app notice ("Scope exclusion extended"). An earlier end date keeps its current rules (in Strict, another exclusion approver with a recent sign-in).
- Docs: server/docs/how-to/mark-out-of-scope.md
