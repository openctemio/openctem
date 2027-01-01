### Fixed: Tell when the AI provider refuses calls

- When the provider account has no credit, or the key or model is refused, the
  administrators who can fix it get one notice, and one when it answers again.
  An organization's own connection tells that organization; the installation's
  tells platform administrators.
- A provider that flaps gives at most one refusal notice a day per connection.
- The assistant now says the account has no credit and who can add it, instead
  of saying the question was refused.
- Docs: server/docs/specs/ai-connection-notices.md
