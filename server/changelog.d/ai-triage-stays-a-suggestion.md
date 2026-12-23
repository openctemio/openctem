### Changed: AI triage checks the rights of the person who asked again before it files a request

- Automatic application of AI triage: before a false-positive request is filed, the person who asked is checked again (active member, permissions, the finding still in their scope). If that no longer holds, the result stays as a suggestion and says why.
- AI triage files no false-positive request on a pentest finding. Such a finding is decided in its campaign. The result is still shown.
- Docs: server/docs/architecture/ai-triage.md (What the verdict changes)
