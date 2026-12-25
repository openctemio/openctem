### Fixed: a scan counts for what it did, not for what its tool could do

- CI/CD, Coverage: a job that only scanned infrastructure code no longer makes dependencies read "Fresh" because the same tool can scan both. The same for scans of a sensor. When the results do not say what a tool did, the cell reads "Not known" (`state: unknown` in `GET /ci/coverage`).
- Gate: an expected scan that no job of the pipeline did fails as "Expected scan missing", also when another scan ran with the same tool. **A project can turn red here after the upgrade**: a policy that blocks, an expected scan, and a shared run that did not do it. Add the job, or take the scan off the expected ones. Older runners, uploaded files and jobs that report in runs of their own get a note, never a failure.
- Gate: a scan that failed stays failed when a later attempt only runs another scan with the same tool again.
- Docs: server/docs/architecture/ci-runner-identity.md, server/docs/how-to/connect-ci-pipelines.md, server/docs/rfcs/RFC-051-ci-runner-identity-and-gate.md
