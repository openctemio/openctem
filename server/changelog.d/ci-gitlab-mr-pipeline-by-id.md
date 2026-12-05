### Fixed: GitLab merge request pipelines get their merge request note and target-branch baseline

- A GitLab merge request pipeline's ID token names the source branch, not the merge request, so the
  gate never knew the merge request: no note was posted on it, its findings were compared with the
  default branch instead of the merge request's target, and a fork's merge request from a branch
  called like the default branch was judged as a default-branch run. The platform now asks GitLab,
  through the organization's connection, for the pipeline the token signs (`pipeline_id`): when it
  is on the run's verified commit, was started by a merge request (`source: merge_request_event`)
  and GitLab files it under a merge request, that merge request
  gets the status and the note and its target branch is the baseline. A merge request pipeline
  never counts as a default-branch run for the gate (no first-run baseline, no repository
  exceptions requested from it).
- Docs: server/docs/how-to/gitlab-merge-request-feedback.md
