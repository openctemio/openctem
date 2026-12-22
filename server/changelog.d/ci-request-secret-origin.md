### Security: a secret from a pull request is raised when the request comes from the repository itself

- A secret found on a pull or merge request becomes an organization finding with a "Rotate" task after the code host confirms that the changes come from the repository, not from a fork. The merge check judges it as a new secret in every case.
- **For organizations without the GitHub App or a GitLab connection:** no "Rotate" task is opened from a pull request anymore. The secret stays on the pull request until a branch of the repository has it. Install the app or connect GitLab to keep the early task.
- Docs: server/docs/rfcs/RFC-051-ci-runner-identity-and-gate.md
