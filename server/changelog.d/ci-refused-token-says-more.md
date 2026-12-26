### Changed: a refused CI job says more about its token

- For jobs refused by a CI server you connected, **Connections** shows the project of the last refused job and the audience in its token, next to the right one. Tokens with a wrong signature and shared CI services show neither.
- When the refused jobs cannot be loaded, the CI/CD page says so, with **Retry**. Before, it could show a green status.
- Vietnamese: the CI/CD page has one word for an accepted job. On a phone, the arrow of each connection is at the right edge.
- A token with a wrong audience that has expired as well: the job's log names both. The texts about a refused token say what is wrong, what to do and then the value, and arrive whole. Before, the end with the fix was often cut off.
- Saving a connection whose stored audience has a space or a line break no longer ends the old audience that its pipelines may still use.
- **Upgrade:** migration `ci_unverified_refusals_token_text` adds two columns to a small table.
- `GET /api/v1/ci/trust-refusals/unverified` returns `token_audience` and `token_repository`.
- **Upgrade note:** Nothing to do. The texts in the log of a refused job changed: a script that looks for the old wording needs the new one.
- Docs: server/docs/architecture/ci-runner-identity.md, server/docs/how-to/gitlab-ci.md, server/docs/specs/ci-wrong-audience.md
