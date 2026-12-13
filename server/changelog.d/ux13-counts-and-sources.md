### Fixed: role member counts, scan approval requesters, run dispatch and open campaigns say the same thing everywhere

- Roles: the list answer gains `team_members_count`, the holders who have the role only through a team. The roles list, the role sheet and the delete dialog name that part ("4 through teams"), and the delete dialog no longer says "Nobody has this role" while people hold it through a team (the API keeps refusing that delete).
- Scan approvals: the requester, the decider and the approvers are named (current members of the organization only), so an approver sees who asked.
- Scan runs: while a run is in progress its Dispatch block says the targets were sent to sensors, not "Every target was scanned".
- Pentest campaigns: a canceled campaign is no longer counted or listed among the open campaigns (the Canceled status filter still shows it).
- Docs: none (corrections of figures and names shown in the console; the new response field is additive and documented in the generated API reference)
