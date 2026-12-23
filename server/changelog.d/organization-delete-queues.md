### Fixed: deleting an organization no longer collides with the background work on its assets

- Deleting an organization while the open ports, domain membership or dashboard worker processed its assets could end in a database deadlock: "Delete now" answered an error and had to be repeated, or the worker's batch failed and ran again later. Both sides now take one lock per organization first. The deletion waits for the running batch, the workers leave that organization alone and go on with the others, and a deletion that fails keeps the queued work. A deadlock with anything else is tried again once.
- Docs: server/docs/architecture/asset-ports.md
