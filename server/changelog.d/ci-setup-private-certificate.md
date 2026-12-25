### Changed: connecting GitLab names the variable for a private certificate

- When this console uses a certificate from a private authority, the first GitLab pipeline failed until somebody read its log. The snippet step of **Connect a CI provider** now names what to add: the group variable `SSL_CERT_FILE`, type File, with your authority and the public roots. It covers every project of the group.
- Docs: server/docs/how-to/connect-ci-pipelines.md, server/docs/how-to/gitlab-ci.md
