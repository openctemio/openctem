### Fixed: pull request checks no longer fail because another migration merged

- A pull request's `Migration Versions`, `buf breaking` and new-code lint steps compared the test merge, fixed when the run starts, with the base branch as fetched later. Anything that landed in between, such as a migration, was reported as removed by the pull request. They now compare with the commit the test merge was made from. Changing, removing or renaming a merged migration still fails, and a version clash with the current base branch is still reported.
- Docs: none (contributor CI only; `server/docs/development/ci-cd.md` is updated)
