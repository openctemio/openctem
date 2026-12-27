### Fixed: two people can change a proxy pool at the same time

- A change to a proxy pool stores only the fields that were changed. Renaming a pool no longer switches it on again when somebody else switched it off in the meantime.
- Docs: server/docs/specs/proxy-pool-destination.md
