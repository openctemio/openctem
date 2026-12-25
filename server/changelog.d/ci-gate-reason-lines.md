### Fixed: one outdated library no longer hides the other problems of a merge request

- The gate listed at most 50 findings, one line each. A library with more than 50 known vulnerabilities took every line, and a vulnerability the change added to the code was missing from the job log, the comment and the run in the console. The gate's decision and its counts were right; only the list was cut.
- A library now takes one line: its installed version, how many vulnerabilities, the worst severity and the version to move to.
- What the change adds comes first, then what was there before. Within that: exposed secrets, known exploited, code, infrastructure, libraries, the highest severity first.
- When something does not fit, the job log, the comment and the run say how many findings are not shown, how many of them block, and link to the list.
- In the run, a secret that was already on the default branch is listed under Notes, because it does not block.
- After a decision reopens a merge request, the counts and the notice to the owners cover every finding that blocked, also those the list left out.
- API: a verdict's reason can carry `count`, `package`, `package_version`, `fixed_version` and `fixed_count`; its summary `not_shown` and `not_shown_blocking`; new reason code `not_shown`. A script that reads one finding per reason must read `count`.
- No migration. Pipelines need no new runner. Verdicts stored before stay as they are.
- Docs: server/docs/how-to/connect-ci-pipelines.md, server/docs/specs/ci-gate-reason-lines.md, server/docs/architecture/ci-runner-identity.md
