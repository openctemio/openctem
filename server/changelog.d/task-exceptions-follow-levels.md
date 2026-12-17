### Behaviour change: task exceptions follow the approval levels

- An exception on a remediation task (accept the risk of, or mark false, the
  task's open findings) now follows Settings > Approvals like a decision on
  one finding. When the levels let you decide every member alone (you hold
  "Approve findings", no member is on an asset you own, the request is not
  made by automation or an AI agent), the exception applies at once: the
  preview says so, the button reads "Apply exception", and each finding is
  recorded as decided by one person (audited, in the decided-alone digest).
  Before, a task exception always waited for a second person.
- As soon as one member needs a second person, the whole exception waits for
  one, at the highest member tier, as before. The union of exclusions and
  each member's acceptance cap are unchanged.
- `POST /api/v1/remediation/tasks/{task_id}/exception/preview` adds
  `decided_alone`; the request answers the batch with status `approved` and
  tier `single` when it was decided alone.
- **Upgrade note:** organizations whose levels ask for a second person
  ("Always", or "Only for serious findings" on a serious member) see no
  change. To have every task exception wait for a second person: Settings >
  Approvals, set "False positive" and "Risk acceptance" to "Always".
- Docs: server/docs/architecture/remediation-tasks.md
