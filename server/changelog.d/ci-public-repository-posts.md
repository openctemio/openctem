### Security: pull request comments on public repositories list only what the pull request adds

- On a public repository, the pull request comment, the check with its annotations and the verdict in the job log give details only of problems the pull request adds. Other problems are a count and a link to the console. Private and internal repositories see what they saw before.
- The job of a public repository is told which results are already decided, not how: its summary no longer names accepted risks.
- The decision and the counts are the same, so no job changes its exit code.
- A repository whose visibility is not known is treated as public. Azure Pipelines, CircleCI, Bitbucket and Jenkins do not state it in the job's token, so their job logs show the count and the link for older problems, also for private repositories, and say why.
- When a repository becomes public, the comments on its open pull requests are rewritten.
- Older comments of GitLab merge request runs whose token names only the source branch are not rewritten when the project becomes public; edit or remove them by hand.
- Docs: server/docs/architecture/ci-runner-identity.md
