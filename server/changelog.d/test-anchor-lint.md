### Internal: a hook test no longer trips the link lint rule of newer lint versions

- Web tests: the unsaved-changes guard test clicks a plain anchor on purpose (that is what the guard intercepts). Its in-app path is no longer a real page, so the rule that asks for the link component on real pages does not flag it.
- Docs: none (test only)
