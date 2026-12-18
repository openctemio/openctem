### Behaviour change: AI assistants may be given write scopes by default

- An organization that never narrowed its AI assistant (MCP) policy now lets
  members grant every scope, write scopes included: adding comments,
  proposing a false positive or an accepted risk, and drafting pentest
  findings. Before, only read scopes could be granted unless the
  organization listed the write ones.
- Unchanged: an assistant asks for a write scope only when it needs it (an
  `insufficient_scope` challenge), the member approves it on the consent
  page, every write runs only after that person confirms the exact action
  in the console, it acts only within that person's own permissions, a
  proposal is still decided by another person, `oct_` API keys never run
  write tools, and the TLP limit applies.
- The policy card now stores a narrower choice as an explicit list; only
  "every scope" is stored as the empty list.
- **Upgrade note:** organizations whose stored scope list is empty (never
  saved the policy, or saved it with exactly every read scope ticked) now
  allow write scopes. Organizations that saved a narrower list keep it. To
  allow read scopes only, an owner or administrator opens Settings > AI
  assistants (MCP) > Policy, unticks the scopes under "Change" and saves.
- Docs: server/docs/architecture/mcp-authorization.md
