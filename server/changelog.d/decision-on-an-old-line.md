### Fixed: a new code problem is no longer hidden by a decision made on another one

- A code finding that was marked not a real issue, accepted or a duplicate keeps that decision for its own code only. When a scanner later reports a problem on the same line without its code, the problem is shown as a new, open finding. It used to take over the old decision when the decided code had moved away.
- When a scanner starts to send the code, a decision made without it moves along only if the report shows one result of that rule in the file and one such finding is stored. A report that says it is partial, covers a change only or is of another branch never moves a decision. Otherwise the result is a new, open finding.
- The timelines of the new and of the decided finding name each other. Stored findings do not change.
- Sensors send a result in parts, and a part does not show whether it is the only result. So a sensor report never moves a decision when the code first arrives.
- **Upgrade note:** no migration and no data change. When a scanner starts to send the code (often after an upgrade of the scanner), each code finding that was decided without it can appear once more as a new, open finding, linked to the decided one. Look at the decided one and make the same decision again if it is the same problem. This happens once per finding.
- Docs: server/docs/architecture/deduplication.md
