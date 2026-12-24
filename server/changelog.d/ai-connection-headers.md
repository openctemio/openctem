### Added: extra headers for an AI connection

- A server at your own address can get up to 10 extra headers with every request, for a gateway that wants a key of its own beside the provider's. In Settings > AI > Own provider and in the console, under Advanced.
- The values are encrypted and never shown again. Changing them asks for the key again, like another address does.
- Upgrade note: a server version from before this setting calls the same address without the extra headers. Before going back to one, remove them or turn the connection off.
- Docs: server/docs/architecture/ai-triage.md (Extra headers)
