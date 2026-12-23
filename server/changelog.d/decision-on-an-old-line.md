### Fixed: a new code problem is no longer hidden by a decision made on another one

- A code finding that was marked not a real issue, accepted or a duplicate keeps that decision for its own code only. When a scanner later reports a problem on the same line without its code, the problem is shown as a new, open finding. It used to take over the old decision when the decided code had moved away.
- When a scanner starts to send the code, a decision made without it moves along only if a complete scan of the default branch shows one result of that rule in the file and one such finding is stored. Otherwise the result is a new, open finding.
- The timelines of the new and of the decided finding name each other. Stored findings do not change.
- Docs: server/docs/architecture/deduplication.md
