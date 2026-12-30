### Fixed: confirming proposed closures no longer fails when another change saves the same findings

- Confirming locks the findings in the same order as other writers, and is tried again after a write conflict.
- Docs: none (a failure is removed; nothing to read about)
