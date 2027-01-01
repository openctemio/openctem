### Changed: a lead that stays blocked is audited once, not on every retry

- A lead that cannot start is retried every 30 minutes. Each retry wrote two audit rows (reopened, blocked
  again) although nothing changed. Now the block is audited when it starts and again when its reason changes.
  Every other move is audited as before, and a lead that leaves a block by itself or through a person carries
  `was_blocked` with the reason. The retry time is unchanged.
- The lead API returns `blocked_reason` only while the lead is blocked.
- Audit rows already written stay as they are. No migration.
- Docs: none (the exploration architecture document is updated in this change)
