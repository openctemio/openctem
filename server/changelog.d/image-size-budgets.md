### Fixed: the images of v0.36.0 were not published

- The migrations image had grown past its size limit, so the build stopped before
  any image of v0.36.0 was published. The limits of the migrations and server
  images are raised. This release contains everything of v0.36.0 and is the one to
  install.
- **Upgrade note:** upgrade from v0.35.2 straight to this release and follow the
  notes of v0.36.0.
- Docs: none (build only, no behaviour change)
