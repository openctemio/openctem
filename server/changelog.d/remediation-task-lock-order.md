### Fixed: creating a remediation task no longer fails while priorities are being computed

- Creating a task (also adding, moving, splitting or merging its findings, accepting a suggestion, and marking a duplicate) could answer 500 when the priority pass or a scan import wrote the same findings at that moment, which is most likely right after an upgrade. These writes now take their findings in the same order and wait for each other; a remediation task write that still meets a conflict runs again as a whole instead of failing.
- Docs: server/docs/architecture/deduplication.md, server/docs/rfcs/RFC-098-remediation-tasks.md
