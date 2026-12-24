### Added: DNS posture lookups on platform sensors, not used yet

- The platform accepts the DNS posture capability (`check.dns_posture@1`) from a platform sensor and can hand it signed
  lookup jobs. The DNS checks still ask the platform's own resolver; nothing changes until a later release uses the jobs.
- The job signer signs such a job for one publicly registered domain only, never for a public suffix or an internal name. At most two
  run at once, and organizations take turns.
- **Upgrade note:** update the job signer together with the platform, as always. Two migrations widen one check on a small table.
- Docs: server/docs/architecture/easm-dns-checks.md
