### Fixed: a finding keeps who it was assigned to, when and by whom

- When a member leaves and their open findings go to somebody else, each finding now says when that happened and who did it. It kept the time and the name of the older assignment. Findings put back in the queue have neither.
- A pentest finding written with an assignee is stored with them. The assignee was dropped until somebody edited the finding.
- Findings assigned before the upgrade are not changed.
- Docs: none (restores what the finding page already shows)
