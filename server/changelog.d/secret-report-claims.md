### Changed: what a report says about a secret check is kept as the report's claim

- A secret finding's "revoked" and "checked at" fields are no longer filled from an uploaded report. What the report said (valid, revoked, checked at) is kept on the finding as the report's claim.
- A secret finding blocks the CI gate and is counted in the new-secrets notice whenever its rule is specific to a provider, whatever is recorded about the key's validity.
- Findings imported before this release keep the values they have.
- Docs: server/docs/rfcs/RFC-051-ci-runner-identity-and-gate.md
