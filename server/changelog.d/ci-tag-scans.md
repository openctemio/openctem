### Added: CI scans of tags

- A pipeline that runs on a tag can upload its results. Before, the upload was refused. The findings are kept on the tag: they show on the run and with the "Only on a branch" filter, and do not count for the organization. A secret on a tag is raised at once.
- A tag's scan is compared with the default branch in the merge check. It closes no finding and does not change the repository's package list.
- The runs list shows a tag by its name.
- Docs: server/docs/specs/ci-tag-scans.md, server/docs/architecture/ci-runner-identity.md, branch-only-findings.md
