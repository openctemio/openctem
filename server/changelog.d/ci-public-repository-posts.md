### Security: pull request comments on public repositories list only what the pull request adds

- On a public repository, the pull request comment, the check with its annotations and the verdict in the job log give details only of problems the pull request adds. Other problems are a count and a link to the console. Private and internal repositories see what they saw before.
- The job of a public repository is told which results are already decided, not how: its summary no longer names accepted risks.
- The decision and the counts are the same, so no job changes its exit code.
- A repository whose visibility is not known is treated as public. Azure Pipelines, CircleCI, Bitbucket and Jenkins do not state it in the job's token, so their job logs show the count and the link for older problems, also for private repositories, and say why.
- When a GitHub repository becomes public, the older comments on its open pull requests are rewritten, up to 180 days back, as later runs are posted.
- On GitLab, comments on merge requests posted before the project became public are usually not rewritten. Check them, and edit or delete them by hand. New comments are correct on GitHub and GitLab.
- The code host keeps the edit history of a comment and the annotations of older checks. Neither can be undone from here.
- Docs: server/docs/architecture/ci-runner-identity.md
