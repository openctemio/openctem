### Fixed: an old package list no longer replaces a newer one

- A package list (SBOM, scan, CI run) is now stored with the time it was made as
  well as the time of its import. A list that is older than the last one of the
  same source and file changes nothing there, and the import says so. Before, an
  old SBOM imported today brought back packages that were already upgraded.
- A list that gives no time is taken as before. A date in the future is not
  believed.
- The preview of an SBOM import already says that the list is older, before
  anything is written.
- The import of an SBOM says when the list was made and whether the file calls
  itself complete: only a complete list can prove that a package is gone.
  When a list that is not complete leaves a package out, nothing proves it gone
  until the next complete list.
- Two lists of the same asset at the same time now always end with the newer one.
- An import and a merge or removal of the same asset wait for each other; before,
  one of the two could fail with a deadlock.
- Migration `20261229054917_package_list_times`: one empty column on
  `asset_software` and one new table; no existing row is changed.
- Docs: server/docs/architecture/software-components.md
