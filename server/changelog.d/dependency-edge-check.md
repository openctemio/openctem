### Fixed: a bad plan could slow the import of a large SBOM

- The database check of each dependency link could read every package of the
  asset, depending on how fresh the table statistics were. It now looks up the
  two packages it joins by their key. What the check refuses is unchanged: a
  link across assets or across organizations.
- A database session that planned this check while the table was still small can
  read the whole table for each link until the table is next analyzed.
- Migration `20261229050519_dependency_edge_check_by_key` replaces one function;
  no table is changed or locked.
- Docs: none (same behaviour)
