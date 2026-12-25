### Fixed: Undo is offered only where it works

- After Confirm, the message offered Undo, and pressing it always failed because a confirmed finding cannot go back to New. The message now has no Undo where there is no way back.
- In Triage, Undo skipped such a finding without a word and undid an older decision instead. It now says which finding was not undone and what it stays as; press Undo again for the decision before it.
- Docs: server/docs/architecture/findings-triage-mode.md
