### Fixed: the outdated CI runner refusal names the current minimum

- A job refused as `runner_outdated` told people to pin openctemio/ci v0.3.0 or later; the platform's minimum is
  v0.4.0 (versions.yaml `ci.min`), so following the advice still failed. The hint now says v0.4.0 (en and vi).
- The trust form's branch examples, its Check a branch placeholder, the how-tos and the tests use a neutral ticket key
  (`feature/PROJ-*`).
- Docs: server/docs/how-to/connect-ci-pipelines.md, server/docs/how-to/gitlab-ci.md
