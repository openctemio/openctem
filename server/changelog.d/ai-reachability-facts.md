### Fixed: the AI gets the same reachability and evidence the finding's page shows

- An AI prompt said that a finding was not accessible from the internet when no scanner had said anything, also when its asset is public. It now says reachable, not reachable or not known, with the reason, from the one rule in `vulnerability.InternetReachOf`. This holds for AI triage, AI agents and the second question.
- The prompts also hold what the page shows and the AI did not get: known exploited, used by ransomware, EPSS, the priority with its reason, and the criticality and exposure of the asset, each within the data class the organization allows.
- The analysis of a finding gets the recorded evidence, when the connection may have it, cleaned and masked like the questions of AI checks. It adds at most about 3,000 tokens. Otherwise the prompt says how much is recorded and that it is not included.
- A severity proposed below the current one is marked for a person when the vulnerability is known to be exploited or the finding can be reached from the internet (`severity_needs_person`). As before, no severity changes without a person.
- An answer from before this change is marked `older_information`, and the page says "Asked with older information". Ask again to renew it; nothing asks again by itself.
- The priority explanation (API and MCP) has `internet_reach`, which keeps "not reachable" and "not known" apart. The assets of a vulnerability show public assets as internet-facing.
- Docs: server/docs/architecture/ai-triage.md, server/docs/architecture/ai-context-masking.md, server/docs/architecture/ai-analysis.md, server/docs/architecture/priority-explainability.md, server/docs/specs/ai-reachability-facts.md
