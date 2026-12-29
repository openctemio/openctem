### Added: pages for the AI permissions

- The role page has a group "AI" with nine permissions in plain words and what each one lets a person do.
- Settings, AI and Outside AI apps open for whoever has the matching permission, each with only the parts that permission reaches.
- "Pause AI" is one press without a code, and the page names who can continue. It stops new AI work on findings, not the assistant.
- The list of who may use AI shows each person's role and says who could use AI by role but is not listed.
- `GET /organization/settings/ai/access/not-listed` (`ai_access:manage`) counts them, or the holders of one role.
- A finding says how many sources of an AI answer the reader cannot open, instead of an empty list.
- Docs: server/docs/specs/ai-rights.md
