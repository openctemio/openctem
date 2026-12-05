### Changed: no CI gate comment on closed, merged or locked pull requests

- A CI run of a GitHub pull request that is already closed, merged or locked no longer posts or
  updates its summary comment; the check run is still set, and the run's decoration detail says
  why the comment was skipped (as for GitLab merge requests).
- Docs: server/docs/how-to/github-app.md
