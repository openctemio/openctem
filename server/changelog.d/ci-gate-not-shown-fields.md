### Added: a verdict says how many of the findings it does not show are older

- API: the summary of a CI gate verdict can carry `not_shown_pre_existing` and `not_shown_pre_existing_blocking`: how many of `not_shown` and `not_shown_blocking` were there before the change. For a public repository the job's copy of the verdict leaves both out and counts only what the change adds.
- Docs: server/docs/architecture/ci-runner-identity.md
