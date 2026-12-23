### Changed: the UI style contract has a words and decoration section, and decoration is counted

- Section 10 of `web/docs/ui-style-contract.md` holds the rules for words and decoration that the copy check already enforces: word budgets, plain words, one voice for errors and toasts, no gradients, tinted icon circles, heavy shadows, large radii, uppercase labels or pulsing motion.
- A new check, `web/scripts/decoration.mjs`, counts decoration per file and rule. Today's count is recorded in `web/scripts/decoration-debt.json` and may only go down; a pull request that adds decoration fails, and a line can state a real exception with `decoration-ok: <reason>`.
- Docs: web/docs/ui-style-contract.md
