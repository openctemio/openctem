### Changed: the key of a service account uses AI through the person responsible for it

- **Read before upgrading:** after the upgrade the key of a service account gets no answer on `/api/v1/mcp` (403 `AI_ACCESS_REQUIRED`) until the person who created the account is on the list of who can use AI. When that person has left, somebody who may use AI makes a new service account and key.
- An organization whose only use of AI was such a key gets no notice about it after the upgrade.
- The key works only while that person may use AI. As before, it also stops when the person who made the key leaves or may no longer manage service accounts.
- The person must be an active member of the same organization. Their role only lets the key in: it keeps its own permissions and sees only the assets of the service account.
- Docs: server/docs/specs/ai-access-list.md, server/docs/architecture/authorization-matrix.md, server/docs/architecture/mcp-server.md, server/docs/how-to/connect-your-ai-over-mcp.md
