### Fixed: GitLab merge request feedback hardening

- Scanner text in a merge request note or pull request comment now also escapes `%`, `$` and `:`,
  so a finding title can no longer create a GitLab milestone or snippet reference, inline math,
  an emoji or a scheme link.
- When two of an organization's GitLab connections sit on one host under different URL paths and
  both cover a project, the run's connection is the one at its token issuer's exact address. When
  the run does not name the path, nothing is posted and the run's detail explains which connection
  to remove, instead of posting through whichever connection was found first.
- A closed or merged merge request gets no note; the commit status is still set and the run's
  detail says why the note was skipped.
- Docs: server/docs/how-to/gitlab-merge-request-feedback.md
