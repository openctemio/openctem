### Changed: a release carries its own changelog section

- The release cut folds the release's changelog fragments into `server/CHANGELOG.md` as `## vX.Y.Z (date)` on the release branch (train and hotfix), keeping the fragment files; the develop follow-up pull request brings the section to develop and deletes them. The cut, and the tagging step, refuse a release tree without its section, and a train is refused while develop's CHANGELOG lacks the previous release's section. Release Publish opens an issue when it cannot open the follow-up pull request (no `RELEASE_TOKEN`).
- Docs: server/changelog.d/README.md
