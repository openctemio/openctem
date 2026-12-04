### Fixed: GitLab projects are judged against their real default branch

- The default branch of a GitLab CI run was the trust configuration's single value, so a project
  whose default branch is `master` or `trunk` under a configuration saying `main` never had a
  default-branch run: no first-run baseline, no findings closed by CI, every merge request finding
  new. When one of the organization's GitLab connections holds the project, the platform now reads
  the project's `default_branch` from GitLab at the token exchange (at most two seconds, reused for
  an hour per organization and project; any failure falls back to the configuration's value). A
  repository's stored default branch still comes first. Nothing the job sends sets it.
- Docs: server/docs/how-to/gitlab-ci.md, server/docs/how-to/connect-ci-pipelines.md,
  server/docs/how-to/gitlab-merge-request-feedback.md, server/docs/architecture/ci-runner-identity.md
