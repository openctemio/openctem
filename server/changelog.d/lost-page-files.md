### Fixed: a page no longer stays on "Loading..." when one of its files is lost

- On a bad line a page asks for a lost file again and goes on. When the file stays lost it reloads once by itself, and then says "This page did not load completely." with a Reload button. It never reloads over typed text.
- The same holds for the sign-in page and the platform console.
- Docs: server/docs/specs/lost-page-files.md, web/e2e/README.md
