### Added: My work says what nobody has taken further

- `my_work` now has `left`: how many findings are confirmed without an owner, have a reported fix that was not checked, are new and not checked, or wait for a person or for more data. Each number names the filter that lists them, so an AI application that finished one finding knows where the next one is.
- The Findings list has a new filter, What AI concluded.
- The numbers cover only findings the person may see, and stop at 10,000. One that takes too long or fails is left out and named; the others and the rest of `my_work` stay. They are kept for 30 seconds for the person who asked. Findings that no AI may check are not among those that wait for a check.
- Docs: server/docs/specs/mcp-connected-work.md, server/docs/architecture/mcp-server.md, server/docs/architecture/list-query-contract.md
