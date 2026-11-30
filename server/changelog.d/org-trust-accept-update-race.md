### Fixed: a trust acceptance and a settings edit no longer overwrite each other

- Accepting a trust is now a compare-and-set on the status `requested`, and a settings edit writes only the settings columns behind a version check. An edit made from an out-of-date copy answers 409 ("The trust changed since you opened it") instead of silently undoing an acceptance or another edit. No migration.
- Docs: none (no setting or screen changed)
