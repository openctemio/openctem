### Fixed: missing scores stay missing, and the Add member dialog tells what joining a team grants

- A finding with no CVSS score no longer shows "Critical (0)", and one with no EPSS percentile no longer reads "0th percentile (raises priority)": the web maps every nullable score at the API boundary and a test fails when a CVSS, EPSS or percentile value is turned into 0 anywhere in the web code.
- New `GET /api/v1/pentest/groups/{group_id}/campaign-roles` (permission to manage group members): how many pentest campaigns a team is on, per role, without naming a campaign. The team's Add member dialog uses it to say, before confirming, what the person gets (team roles, data access, campaign roles).
- Docs: server/docs/architecture/pentest-campaign-team.md
