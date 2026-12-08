### Fixed: the synthetic seed never changes platform rows

- The schema filler of `seed -profile full|fill|volume` no longer adds rows under platform parents to tables without their own tenant column (built-in roles' permissions, built-in compliance frameworks' controls, built-in tools' capabilities): those rows only point at the synthetic tenant's own rows.
- Generated values never mark a synthetic row as a system, built-in, global or platform row, nor give it a platform scope.
- The writing profiles refuse a database that holds any organization other than the system tenant and `seedfull-*` tenants.
- A database test fingerprints every platform row and the built-in roles' permissions before and after a full fill.
- Docs: `server/scripts/seeds/README.md` (Safety)
