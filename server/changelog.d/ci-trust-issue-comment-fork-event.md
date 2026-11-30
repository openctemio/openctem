### Behaviour change: CI jobs started by a comment count as fork events

- A GitHub Actions job started by `issue_comment` is now treated like `pull_request_target` and `workflow_run`: anyone who may comment starts it, it runs with the repository's identity on the default branch, and a job that checks out the commented pull request runs the fork's code. The CI token exchange refuses it unless the trust configuration's **Admit fork pull requests** switch is on; when admitted, its findings go to a `fork/...` branch that never counts as exposure, and no check is posted on the base commit.
- **Upgrade note:** a comment-triggered scan job that should keep reporting needs **Admit fork pull requests** on its trust configuration (CI/CD, Trusted pipelines); the refusal is listed under Recent refused tokens with the reason `fork_pull_request`.
- Docs: server/docs/how-to/connect-ci-pipelines.md
