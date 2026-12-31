### Changed: `get_guide` gives the whole guide in one answer

- One call with the name of a guide returns the instructions and the files every run reads, so an application no longer asks for them one by one.
- With `openctem-verify-findings`, the new argument `kinds` adds the files of up to 4 kinds of finding. Asking for one file with `file` works as before.
- Docs: server/docs/how-to/connect-your-ai-over-mcp.md
