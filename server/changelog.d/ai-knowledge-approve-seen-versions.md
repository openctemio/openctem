### Fixed: approving AI knowledge decides only the versions the approver was shown

- An approval now applies to the pending versions the approver saw when the four-eyes check ran. A version added while the approval was running, including one written by the approver, stays pending and needs its own decision. Adding a version takes the same source lock as a decision. No migration.
- Docs: none (no setting or screen changed)
