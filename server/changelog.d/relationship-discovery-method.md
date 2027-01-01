### Fixed: the server records how a relationship was found

- `discovery_method` sent to the create relationship and batch create endpoints is now ignored: a link made through the API is recorded as `manual`. Requests that send the field keep working.
- Docs: server/docs/architecture/asset-relationships.md#access
