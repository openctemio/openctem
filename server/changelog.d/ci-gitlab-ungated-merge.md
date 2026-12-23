### Added: an alert when a GitLab merge request was merged without passing the merge check

- The channel event **CI Ungated Merge**, so far for GitHub, is also sent for GitLab projects of a connected group: a commit on the default branch came with a merge request whose last verdict was not a pass, or that was never checked.
- Docs: server/docs/rfcs/RFC-077-ci-enforced-gate-and-pr-feedback.md, server/docs/how-to/gitlab-ci.md
