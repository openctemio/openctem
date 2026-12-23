### Added: exposure chains mark the steps every route needs

- `GET /attack-surface/exposure-chains` returns `hops[].required`: true when every known route to the target passes through
  that asset. The MCP tool `get_exposure_chains` returns it too. The console does not show it yet.
- A step outside the reader's data scope stays hidden and carries no mark.
- Docs: server/docs/architecture/attack-paths.md
