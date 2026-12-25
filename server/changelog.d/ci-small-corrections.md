### Fixed: small corrections in the CI/CD lists

- CI/CD, Pipelines: the tile "Failing gate" says how many pipelines fail on other branches, so a 0 no longer stands above red rows without a word. `GET /ci/pipelines` has `failing_elsewhere`.
- CI/CD, Pipelines: a pipeline that runs on time but has no result on the default branch reads "No default-branch result", not "Fresh" in grey.
- CI/CD, Coverage: the criticality of a repository is written in the reader's language.
- On a phone card a label stands on the same line as the state beside it.
- Docs: server/docs/architecture/ci-runner-identity.md, web/docs/ui-style-contract.md
