### Security: reads that belong to a finding follow the finding's access rule

- Everything read under a finding (evidence, history, tickets, checks and the rest) now follows the same access rule as the finding itself, for people, API keys and connected applications. Who can open a finding does not change.
- Docs: server/docs/architecture/authorization-matrix.md
