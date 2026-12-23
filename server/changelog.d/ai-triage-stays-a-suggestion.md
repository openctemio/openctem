### Fixed: an AI triage result files a request only while the person who asked still has their rights

- Automatic application of AI triage: before a false-positive request is filed, the person who asked is checked again (active member, permissions, the finding still in their scope). If that no longer holds, the result stays as a suggestion and says why.
- AI triage files no false-positive request on a pentest finding. Such a finding is decided in its campaign, and the request could not be approved. The result is still shown.
- Docs: server/docs/architecture/ai-triage.md (What the verdict changes)
