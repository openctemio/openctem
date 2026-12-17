### Behaviour change: a new API key may live up to a year by default

- The maximum lifetime of a new organization API key, for an organization
  that never chose one, is now the platform ceiling (365 days) instead of 90
  days. Integrations no longer break silently three months after they were
  set up. The expiry notices before a key ends are unchanged.
- An organization that saved a maximum keeps it; existing keys keep their
  own end date.
- **Upgrade note:** no migration. To keep keys short: Settings > API keys,
  "Maximum key lifetime", for example 90 days (a shorter maximum
  applies at once and needs no re-verification).
- Docs: server/docs/architecture/api-keys.md
