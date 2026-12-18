### Changed: an OS fix not yet published for the image's architecture warns instead of blocking the release

- The image guard fails on a fixable HIGH/CRITICAL OS advisory only when the fixed package is available for the image's own architecture (the Alpine package index of that arch serves a different version than the installed one). Otherwise it prints a warning naming the package, the versions and the architecture. Anything it cannot decide keeps blocking. The report adds `fix_published`.
- Docs: none (release pipeline only, no product behaviour change)
