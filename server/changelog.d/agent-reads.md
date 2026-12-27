### Added: a connected AI application reads vulnerabilities, threats, knowledge and figures

- An application can now answer "does this CVE touch us" (`get_vulnerability`), show the vulnerabilities list with every filter of the page, emerging threats, indicators and where they matched, threat groups, the approved knowledge of your organization and your teams, the figures of the insight pages, what the organization's own AI said about a finding, and the names of leaked accounts.
- Each answer is the answer of the page for that person: same assets, groups, campaigns and private programs, same permission and module. A connection needs an access that covers the subject, such as "Read for you".
- Not sent: names and notes of people, knowledge in folders marked restricted, and for leaked accounts the password, its kind and where it leaked. The words of the organization's AI come only where the details of the finding may be sent.
- The built-in assistant uses the same `get_vulnerability`: it now also says whether you are affected, and needs the right to read findings too.
- `list_active_cves` no longer counts findings of campaigns that are kept from AI.
- Docs: server/docs/architecture/mcp-tools/reads.md, server/docs/specs/agent-reads.md
