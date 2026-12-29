### Fixed: the policy for outside AI applications shows what a wide right already includes

- Settings > MCP > Policy: while "Read what you may read yourself" is ticked, the narrower reading rights show ticked and locked, with the reason. Before, one of them could be unticked and saved although connected applications went on reading. The same holds for "Make changes you may make yourself" and "Comment, report fixes, send requests" over the narrower rights to change.
- Unticking the wide right gives the narrower ones back as they were stored. Saving another setting leaves the list of rights unchanged.
- To stop applications from reading one kind of data, untick the wide right first, then that kind.
- Shorter connections are saved without the question about more access. An unset number of days counts as 90, in the comparison and in the question; it was taken as 0. Emptying the field, which means 90 days, now asks when connections lasted less.
- "Take work you give it and report back" is translated.
- Docs: `server/docs/architecture/mcp-authorization.md`
