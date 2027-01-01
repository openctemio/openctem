### Fixed: software keeps its history when the catalog joins two products

- When a catalog update finds that two products are one, an asset that had the same version of both keeps the day it
  was first seen, its license and every dependency link. The links and the earlier date used to be lost.
- Where both products had a current version at the same port, the one seen last stays current and the other becomes
  history.
Docs: server/docs/architecture/vulnerability-matching.md
