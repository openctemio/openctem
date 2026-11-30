### Fixed: verifying a finding is audited, keeps its first verifier and needs a second person

- `POST /api/v1/findings/{id}/verify` now saves the verifier. Until now the call answered 200 with the verifier set but never wrote `verified_by` and `verified_at` to the finding.
- It works only on a `resolved` finding (409 otherwise, so a false positive or an accepted risk is no longer stamped) and keeps the first verifier (409 if already verified).
- **Behaviour change:** the person who resolved a finding can no longer verify it while another person who can verify it (an owner, an admin or a holder of `findings:verify` with the finding in their data scope) exists: 403 `VERIFIER_IS_RESOLVER`. In an organization where nobody else can, the resolver may verify and it is recorded as self-verified.
- Every verify writes a `finding.verified` audit row and a timeline entry.
- Docs: server/docs/architecture/finding-status-lifecycle.md
