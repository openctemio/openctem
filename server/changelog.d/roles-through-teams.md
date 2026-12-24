### Changed: a role held through a team counts wherever people are listed by role

- Approvers of scope entries, exclusions, findings and scans, people who may verify a fix, approval rules for a role, and recipients of the threat digest include people who hold the role through a team, as permissions already did.
- After the update: a request that one person could decide alone until now may wait for a second person, because people with a team role count as approvers. They also start to get approval requests.
- Approvals wait for members of the security pool who hold the role through a team.
- Docs: server/docs/architecture/authorization-matrix.md
