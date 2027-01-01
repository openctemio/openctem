### Changed: `get_guide` gives the whole guide in one answer

- One call with the name of a guide returns the instructions and the files the job reads, so an application no longer asks for them one by one.
- For `openctem-verify-findings` that includes every kind of finding; the new argument `kinds` narrows it to up to 4 kinds. Asking for one file with `file` works as before.
- Docs: server/docs/how-to/connect-your-ai-over-mcp.md
