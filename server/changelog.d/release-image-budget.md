### Fixed: the v0.38.5 images could not be published

- v0.38.5 was tagged but has no images and no release: the database migration image had grown past its size limit, and the release stopped there. This version holds everything planned for v0.38.5. The limits for the migration and server images now leave room for the next releases.
- **Upgrade note:** upgrade from v0.38.4 or older directly to this version.
- Docs: none (release packaging, no change in how the product works)
