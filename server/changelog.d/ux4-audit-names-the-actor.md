### Fixed: the audit log names the person who acted, and the export keeps the message

- Audit rows written with only the actor's id (campaign member role changes and every other write that did not pass an address) now record the actor's address when written, and the list, the detail and the export fall back to the user's address for rows already stored, so an owner's own change no longer reads "System". Only a row with no actor id reads as the system.
- The campaign member role change message names the member and the campaign, and the row carries the campaign name.
- The audit export gains `message` and `metadata` columns at the end of each row.
- Docs: server/docs/architecture/security-overview.md lists the export columns and the actor rule.
