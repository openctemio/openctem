### Fixed: notifications and software updates no longer show raw templates or keys

- A notification text whose plural part holds a value of its own (for example "and 20 more (3 of them on a shared provider edge, ...)") is shown as a sentence instead of its raw template. Plural parts now accept values and nested plural parts.
- Console, System, Software updates: a last-check error that is not one of the known codes shows a plain sentence instead of the text key.
- Docs: none (display fix, no behaviour or API change)
