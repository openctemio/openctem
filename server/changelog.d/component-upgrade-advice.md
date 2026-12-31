### Fixed: the upgrade advice of a component says what it does not fix

- The version list of a component called an upgrade complete although a vulnerability had no fix, or was fixed
  only on another release line. Each open vulnerability is now judged on its own: the page says how many of them
  the version fixes, which higher version fixes more, and how many have no known or no comparable fix.
- The version list of a widely used component no longer takes minutes for a person with limited access right after a
  large first import.
- API: `upgrade` in `GET /api/v1/components/{id}/versions` has new counts, and its `version` can be empty when no
  known fix can be advised.
- Docs: server/docs/architecture/software-components.md
