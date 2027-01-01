### Fixed: one history entry for a repository made again at the code host

- Several jobs that brought the new repository id at the same moment could each
  write the same entry in the asset's history. It is now written once.

Docs: none (the documented behaviour, one entry for each new id, is unchanged)
