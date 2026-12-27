### Added: AI applications use saved views and see what changed

- `list_findings` takes `view`, the id or name of a saved view, and gives what the Findings page gives for it. `list_saved_views`
  lists the views the person can use.
- `my_work` lists the findings of the person on which something happened since the last time, and a cursor to go on from.
- Docs: server/docs/architecture/mcp-tools/read.md
