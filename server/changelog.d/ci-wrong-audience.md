### Changed: a CI job with the wrong audience is easy to see and to fix

- An alert "CI jobs refused" when a CI server you connected keeps sending jobs whose token is refused, for example for its audience: after 20 refusals of one cause, once, until 24 hours pass without one. It uses the event "CI token refusals". Shared CI services raise no such alert, and neither do tokens with a wrong signature.
- The CI/CD page says it in the status sentence, on the connection, in its panel and above the pipelines, as long as no job of that connection was accepted after it. Before, the page could show a green status next to refused jobs.
- The page shows the audience of the connection with a Copy button. Before, it always named the default audience, also for a connection with its own.
- A space, a tab or a line break pasted together with the organization id no longer refuses the job. The audience is compared without white space at its ends; everything else about it has to be equal as before.
- The job's log says when the token was made for another organization id than the one in `OPENCTEM_TENANT_ID`. Before, the id was cut out of the text and the audience looked empty.
- Every cause has its own count, and the count says since when.
- **Upgrade note:** no action. Migration `ci_unverified_refusals_per_cause` changes the key of a small table. A count from before the upgrade stays with the cause seen last. While a server of the previous version still runs, a count can be lost; the answer to the job does not change.
- `GET /api/v1/ci/trust-refusals/unverified` returns `signed`, and `last_used_at` of each connection. `GET /api/v1/ci/trust-refusals` returns the same in `unverified`, so the CI/CD page needs no extra request for the warning.
- Docs: server/docs/how-to/connect-ci-pipelines.md, server/docs/how-to/gitlab-ci.md, server/docs/architecture/ci-runner-identity.md, server/docs/specs/ci-wrong-audience.md
