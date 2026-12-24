### Fixed: a busy job signer no longer uses up a job's returns

- When the job signer's rate ceiling for an organization or a sensor was reached (429), the job went back to the queue as a counted return, and a long busy period could fail it with "max re-queues exceeded". Now the job goes back free and is never failed for it, the claims of that organization (or sensor) wait one second, the rest of the claim is not put to the signer, and the task says why it waits ("the job signer's rate limit was reached").
- Docs: server/docs/architecture/job-dispatch.md, server/docs/architecture/placement.md, server/docs/specs/signer-rate-refusal.md
