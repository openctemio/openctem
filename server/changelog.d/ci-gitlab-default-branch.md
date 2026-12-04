### Fixed: GitLab projects are judged against their real default branch

- The default branch of a GitLab CI run was the trust configuration's single value (or a default
  inferred from earlier scans), so a project whose default branch is `master` or `trunk` under a
  configuration saying `main` never had a default-branch run: no first-run baseline, no findings
  closed by CI, every merge request finding new. When one of the organization's GitLab connections
  holds the project, the platform now reads the project's `default_branch` from GitLab at the
  token exchange (at most two seconds; reused for an hour per API process, organization and
  project; any failure keeps the stored or configured value). Nothing the job sends sets it.
- GitLab's answer is recorded on the repository (audited as `branch.set_default`) and replaces a
  default that was inferred, imported or recorded earlier. A default branch an administrator set
  through the branch API is never replaced, and GitLab is not asked for that repository.
- Schema: `repository_branches.default_source` (`admin`, `provider`, `connection`, `inferred`;
  nullable, no backfill). Existing defaults have no source and count as replaceable.
- Docs: server/docs/how-to/gitlab-ci.md (also: creating an "every project" configuration always
  switches on "Protected branches and tags only" and new-group notices),
  server/docs/how-to/connect-ci-pipelines.md, server/docs/how-to/gitlab-merge-request-feedback.md,
  server/docs/architecture/ci-runner-identity.md
