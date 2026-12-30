### Fixed: teams made close together can have the same access level

- Giving a second team the same access level within about a minute of the first failed with a server error. Each team now gets its own managed role. Existing roles are not changed.
- Docs: none (no documented behaviour changes)
