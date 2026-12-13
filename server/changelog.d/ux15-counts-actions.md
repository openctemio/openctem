### Fixed: counts that match what a decision changes, and actions that say why before they refuse

- Group exceptions: once a finding is left out of a pending group, the list row, the sheet heading, the confirmation and the task banner count only the findings still waiting. The API returns `pending_count` on a group exception (member_count still counts every member the group started with).
- Exceptions: an approver whom the approval policy refuses (they requested the rule, own the asset it matches, or already signed) sees Approve disabled with the reason before any confirmation. The read of one pending rule returns `viewer_approval_refusal` (code and reason) to holders of the approve permission. Approve still checks everything.
- Remediation tasks: after Mark fixed, the result names what was done ("1 finding claimed fixed.") and the next step for each finding: a queued re-check, or a reviewer under Ready to close for a finding nothing re-checks. Mark fixed is no longer offered when the task has no open finding.
- A person whose open organization is suspended can open their other organizations or their account settings from the suspension screen, besides signing out.
- Docs: none (the behaviour of each action is unchanged; the screens say more about it)
