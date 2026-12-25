### Changed: Approvers approve only scans they see completely

- Approving a scan now needs access to every target of it, including the members of its asset groups and what its rule chooses. An approver without that access is told so and can still reject. Somebody with full access has to approve the scan.
- The request goes to the approvers who can approve it. When no approver of the rule can, the owners are told.
- API: approval requests carry `approve_blocked: targets_hidden` for such an approver, and approving answers 403 `SCAN_APPROVAL_TARGETS_HIDDEN`. `eligible_approver_count` counts the approvers who see every target.
- Docs: server/docs/architecture/scan-approval.md
