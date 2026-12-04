### Changed: pull and merge request feedback says what to fix when the code host refuses it

- When GitLab or GitHub refuses the gate's commit status, check or note, the run's feedback state
  now says what to change: an expired or revoked GitLab token, the api scope and Developer role a
  GitLab group access token needs, a project outside the connected group, or the GitHub App
  permissions (Checks and Pull requests: write). Rate limits and server errors are retried with
  backoff, as before, and say so.
- Docs: server/docs/how-to/gitlab-merge-request-feedback.md

### Security: scanner text in a pull or merge request comment can never mention anybody

- An at sign in a finding title or message (for example `@all`) was only backslash-escaped in the
  gate's comment, which some code host versions still read as a mention. It is now also followed by
  an invisible word joiner, so no version notifies anybody from scanner text.
- Docs: server/docs/how-to/gitlab-merge-request-feedback.md
