### Added: a gate policy can fail a CI job when the platform cannot be reached

- By default an outage never fails a build: the job passes with a warning that nothing was judged. The gate policy has a new setting, **Fail the job when the platform cannot be reached**, for organizations that let nothing merge unjudged. It is off for every existing policy, counts only where the policy blocks merges, and can be inherited and locked like the other settings.
- It needs a CI runner release that knows the setting; an older runner keeps passing with the warning. A job that cannot sign in at all still passes: set `OPENCTEM_ON_UPLOAD_ERROR=fail` in the pipeline for that case.
- API: `fail_on_outage` on the gate policy and in the answer of `POST /api/v1/ci/oidc/exchange`.
- Docs: server/docs/specs/ci-fail-on-outage.md, server/docs/architecture/ci-runner-identity.md, server/docs/how-to/gitlab-ci.md
