### Changed: An AI application comments on many findings in one call

- `add_finding_comment` takes `comments`: up to 50 in one call, one for each finding, each with its own text and result. Each finding is answered by itself: whether the comment was written and which result stands. A person who follows many of them gets one notice for the call. The rights, the limits and the rules about who reads a comment are those of single calls. Where a person or the organization wants to be asked first, an application still sends one comment at a time.
- Docs: server/docs/specs/ai-acts.md, server/docs/architecture/mcp-server.md
