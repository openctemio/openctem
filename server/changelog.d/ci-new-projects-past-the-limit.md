### Changed: past the limit of accepted projects, a new GitLab project waits for approval

- A connection that accepts every project of a self-managed GitLab accepts up to 500 new projects of a group and 2000 in all by itself. Past that a new project was let in without being listed. It now waits under New repositories, with the reason, until an administrator approves it or its group.
- Projects that are accepted already, and projects whose jobs ran before, are not affected.
- API: `accepted_full` on a group of waiting projects.
- Docs: server/docs/architecture/ci-runner-identity.md
