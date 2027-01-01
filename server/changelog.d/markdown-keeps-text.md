### Fixed: comments keep their lines and what stands in angle brackets

- Comments, pentest fields, notes, dashboard texts and descriptions of manual and pentest findings keep single line breaks. Text such as `List<String>` or `<your-token>` is shown as written. Raw HTML is shown as characters, not applied. Uploaded `.md` files read as before.
- Nothing in a text is dropped silently.
- A reason under a status change keeps its lines.
- Nothing stored changes, so older comments show correctly at once.
- Docs: none (no setting or step changes; text now appears as it was typed)
