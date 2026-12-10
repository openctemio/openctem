### Changed: pipeline snippets pin CI runner v0.7.0

- The console's pipeline snippets (GitHub Actions, GitLab CI) now pin openctemio/ci v0.7.0, whose signed images are pinned by digest in the release. The minimum runner version is unchanged (v0.4.0), so runners on older releases keep working and show "update available".
- Docs: server/docs/how-to/connect-ci-pipelines.md
