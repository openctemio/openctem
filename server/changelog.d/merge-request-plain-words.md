### Changed: CI gate: the check and the merge request comment say what to fix, and how

- The comment on a pull or merge request lists the problems that must be fixed,
  then the other new ones: what each one is, where, how to fix it and a link to
  it. The check's title and annotations use the same words.
- The verdict a CI job gets has a new `markdown` field with the text of that
  comment, for the job's summary page.
- Older problems that do not fail the check are now counted in one line, not
  listed.
- A value that looks like a credential is hidden wherever a tool quotes it in
  the comment, the check, the commit status and the job's verdict.
- Docs: server/docs/how-to/github-app.md, server/docs/how-to/gitlab-merge-request-feedback.md
