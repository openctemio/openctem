### Added: campaign types

- Every campaign now has a type inside its kind: pentest campaigns are Test campaigns (types `pentest`, `red_team`, `bug_bounty`, `vuln_assessment`, `cloud_review`, `third_party`, `due_diligence`, `automated`) and remediation campaigns are Fix campaigns (types `fix`, `emergency`). Create requests take an optional `type`; responses carry it. Existing campaigns read as `pentest` and `fix`.
- Upgrade note: no API stop needed; two additive migrations (a `type` column with a constant default on each campaign table and a shape check added `NOT VALID`, then validated); no data changes.
- Docs: server/docs/architecture/campaigns.md
