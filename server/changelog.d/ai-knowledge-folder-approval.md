### Changed: approving a knowledge folder no longer approves the texts in it

- `POST /ai/knowledge/sources/{id}/approve` lets AI agents read the approved texts of a new folder, or of one that was off. Texts that wait stay waiting and are approved one by one, each by the digest of what was read (`POST /ai/knowledge/files/{id}/approve`). `acknowledge_quarantine` in its body is ignored.
- A client that approved texts through the folder must approve each file. Approving a folder that is already approved answers 409.
- Docs: server/docs/architecture/ai-knowledge.md
