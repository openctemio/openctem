### Fixed: "Only the default branch" no longer gives a workflow that every pull request job fails on

- The setup wizard's "Only the default branch" choice set the branch rule to the default branch, but the GitHub workflow it showed still ran on pull requests, and a pull request is matched as `pull/<number>`, so every such job was refused. The workflow now runs on pushes to the default branch only for that choice, and the connection's snippet follows its branch rules the same way.
- The CI runner identity RFC and the built-in policy description now match the code: a GitHub pull request never matches on its source branch, and the built-in gate default is warn (not blocking).

Docs: server/docs/how-to/connect-ci-pipelines.md
