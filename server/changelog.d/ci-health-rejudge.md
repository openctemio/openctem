### Changed: a CI configuration's Health judges refused jobs by the current rules

- `GET /api/v1/ci/trust-refusals` returns `now` for each refused job: whether the current trust configurations would admit it (`admitted`, with the configuration, rule and entry, such as refs `feature/*`), still refuse it (`refused`, with the reasons it would get now) or cannot judge it again (`unknown`). Display only: nothing is admitted or re-run.
- New refusal records keep the normalized claims the rules read (`metadata.claims`); records written before are judged again for GitHub and GitLab only, and only an admission is trusted.
- Health opens with the state in plain words ("Healthy: no job refused since the rules changed", "2 kinds of job refused in the last 7 days"); the last accepted job is the second line. Jobs the rules now admit fold into "Allowed by the current rules" without a fix, and no longer count as refused on the connection row, the status line or the Pipelines notice.
- Identical refused jobs show how many and when the first and last came; a refused branch in a folder also offers its family (`Allow feature/*`) next to the exact branch.
- Docs: server/docs/how-to/connect-ci-pipelines.md (A configuration's Health), server/docs/architecture/ci-runner-identity.md (trust-refusals `now`).
