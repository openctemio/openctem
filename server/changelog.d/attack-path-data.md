### Fixed: attack paths count only what is true now

- A branch-only, held or out-of-scope finding no longer makes an asset a target
  or a step of an attack path, and an archived or inactive asset is no longer
  part of a path. **You may see fewer paths after the upgrade:** the paths that
  disappear rested on such data.
- A finding whose asset is no longer on a path can get a lower priority, because
  the path was one of its reasons.
- A step with no open finding no longer counts as certain. It has no weight, a
  path with one is listed after paths of the same length without, and it gets no
  likelihood. In the API, such a node has no `weight` field.
- No migration.
- Docs: server/docs/architecture/attack-paths.md
