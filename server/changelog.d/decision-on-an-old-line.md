### Fixed: a new code problem is no longer hidden by a decision made on another one

- A code finding that was marked not a real issue, accepted or a duplicate keeps that decision for its own code only. When a scanner later reports a problem on the same line without its code, the problem is shown as a new, open finding. It used to take over the old decision when the decided code had moved away.
- When a scanner starts to send the code, a decision made without it moves along only if the report shows one result of that rule in the file and one such finding is stored. A scan of a change or of another branch never moves a decision, and neither does an imported file or a CI job that did not scan the whole repository. Otherwise the result is a new, open finding.
- The timelines of the new and of the decided finding name each other. Stored findings do not change.
- A sensor sends a very large report in parts, and a part does not show whether it holds the only result. Such a report never moves a decision.
- **Upgrade note:** no migration and no data change. When a scanner starts to send the code (often after an upgrade of the scanner), a code finding that was decided without it can appear once more as a new, open finding, linked to the decided one, when the report leaves a doubt or the first one is of another branch. Look at the decided one and make the same decision again if it is the same problem. This happens once per finding.
- Docs: server/docs/architecture/deduplication.md
