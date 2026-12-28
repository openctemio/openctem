### Fixed: a finding keeps who it was assigned to, when and by whom

- When a member leaves and their open findings go to somebody else, each finding now says when that happened and who did it. It kept the time and the name of the older assignment. Findings put back in the queue have neither.
- A pentest finding written with an assignee is stored with them. The assignee was dropped until somebody edited the finding.
- A pentest finding says who assigned it, when it is created and when it is given to somebody else. The name was missing, or was the one of the assignment before. Saving other changes of the finding keeps both.
- "Unassign" in the pentest finding form takes the finding back; nothing happened before. In the API, an empty `assigned_to` means nobody, and an edit without it changes nothing.
- When the campaign role of the chosen person cannot be read, the pentest finding is not saved and the answer is 503, try again. The person was assigned unchecked before.
- An assignment made by an automation no longer shows the name of the person who assigned the finding before it.
- Findings assigned before the upgrade are not changed.
- Docs: none (restores what the finding page already shows)
