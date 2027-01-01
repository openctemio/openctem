### Fixed: connecting an AI application again follows your last choice about asking

- The consent page starts "Ask me before each change" the way your last connection of that application was, and you can now
  clear the box. An older connection that was set to ask no longer switches it on again.
- The audit entry of the approval records the choice (`ask_first`) and the one before (`ask_first_before`).
- No migration, and no existing connection is changed or ended.

Docs: none (the consent page says it itself; the design is in `server/docs/specs/ai-acts.md`)
