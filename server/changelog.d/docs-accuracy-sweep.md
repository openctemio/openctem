### Changed: documentation matches the code

- The README image list no longer names an image no workflow builds, `server/README.md` speaks of sensors and no longer quotes counts that go stale, `web/README.md` and `web/CLAUDE.md` describe where the platform console lives and how the web console fetches data, and `SECURITY.md` drops its decorative separators.
- Broken links are fixed and backticked file paths that no longer exist are corrected or reworded.
- `scripts/docs_check.py` now fails on a backticked repository path that does not exist; intentional exceptions are listed in `scripts/docs_check_paths_allow.txt`.
- Docs: none (this change is the documentation fix itself)
