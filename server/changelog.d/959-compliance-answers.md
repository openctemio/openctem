### Fixed: compliance keeps your answers and counts open findings

- Saving a control assessment no longer writes a blank record over the stored one when reading it fails.
- Emptying the owner, notes, priority or due date now clears it. A field an API client leaves out keeps its stored value.
- A control shows the open findings mapped to it that you may see. The evidence figure, which had no data behind it, is gone.
- Docs: server/docs/architecture/compliance-checks.md

### Security: compliance changes are in the audit log

- Changing a control assessment, mapping a finding to a control and removing a mapping are recorded, with the values before and after for an assessment.
- Docs: server/docs/architecture/compliance-checks.md
