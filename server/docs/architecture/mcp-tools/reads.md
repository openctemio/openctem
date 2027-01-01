# What the read tools send

What these MCP tools read, and what they never send: vulnerabilities, emerging threats, threat intelligence, the organization's
knowledge, the figures of the insight pages, the internal AI's answers and leaked accounts.
Requirements and scenarios: [agent-reads](../../specs/agent-reads.md). The gate, the connection and the guard on results:
[MCP server](../mcp-server.md).

## The tools

All of them read as the person the connection belongs to. Except `get_vulnerability` they are not in the tool list:
`find_tools` names them and `read_with` runs them.

| Tool | Permission | Module | The page's routes |
|---|---|---|---|
| `list_vulnerabilities` | `findings:read` and `findings:vulnerabilities:read` | none | `GET /vulnerability-exposures` |
| `get_vulnerability` | `findings:read` and `findings:vulnerabilities:read` | none | `GET /vulnerability-exposures/{vuln_id}`, `.../assets`, `GET /vulnerabilities/cve/{cveId}` |
| `list_threats`, `get_threat` | `findings:vulnerabilities:read` | `threat_intel` | `GET /emerging-threats`, `.../{id}` |
| `list_indicators` | `threat_intel:read` | `iocs` | `GET /iocs`, `/iocs/matches`, `/iocs/{id}`, `/iocs/{id}/matches` |
| `list_threat_actors` | `threat_intel:read` | `threat_intel` | `GET /threat-actors`, `/threat-actors/{id}` |
| `search_knowledge` | `ai_knowledge:read` | `ai_triage` | `GET /ai/knowledge/sources`, `.../{id}` |
| `get_program_figures` | `dashboard:read` | none | `GET /dashboard/executive-summary`, `mttr-analytics`, `velocity`, `risk-trend`, `process-metrics`, `program-metrics`, `data-quality` |
| `get_ai_answer` | `findings:read` | `ai_triage` | `GET /findings/{id}/ai-triage` |
| `list_ai_questions` | `findings:read` | `ai_triage` | `GET /findings/ai-triage/requests` |
| `list_leaked_accounts` | `findings:credentials:read` | `credentials` | `GET /credentials/identities`, `/credentials/stats` |

`get_program_figures` and `finding_stats` answer with `open`, the
[open block](../dashboard-metrics.md#the-open-block): say the open work, and the
informational findings beside it. `finding_stats` leaves the findings of
campaigns kept from AI out of the block; when the block cannot be counted it
answers without it, `open` being the plain number. `list_findings` does not
carry the block. `get_program_figures` does not send `findings_total`.

`list_active_cves` is the short form of `list_vulnerabilities`; both read the same list.

## What is left out

| Tool | Never sent | Why |
|---|---|---|
| all | findings of a campaign whose TLP is above the organization's limit for AI | they are not named, linked or counted per vulnerability |
| `get_vulnerability` | the owner of an asset, the place of each finding, the EPSS trend | people are not sent; a place is part of a finding's details |
| `get_threat` | the note a person wrote, who wrote the advisory card, ids of findings and tasks | `list_findings` with the CVE has the findings |
| `list_indicators` | a match on a finding the person or AI may not read | the answer says `some_left_out`, without a number |
| `search_knowledge` | folders marked restricted, folders of other teams, files that wait for approval | also for an administrator; the answer says the same whether such a folder exists or not |
| `get_program_figures` | the riskiest findings of the summary | they are rows: `list_findings` has them |
| `get_ai_answer` | the AI's quotes, and who asked | `words` (summary and reasons) come only where the [details of the finding](../mcp-server.md#details-of-a-finding) may be sent, cleaned as a description is, and by the same rules for a leaked secret; `words_reason` says why not. Over the limit of findings read with details (`too_many_reads`) the verdict still comes. An answer without words (`none`) uses up no read |
| `list_ai_questions` | the search of the page | it also looks at the place of a finding and at parts of its title that are not sent |
| `list_leaked_accounts` | the password, its kind, and where it leaked | they are read in the console, one at a time, and audited |

The figures count what the page counts, campaigns kept from AI included: a total names nothing.

## Rules for every answer

- `calculated_at` says when the answer was put together.
- A list inside an answer has at most 25 rows, with its `total` and `truncated`. A trend keeps its first and last day and days
  spread evenly between them.
- A figure that was not measured is `null`. A section that the person's part of the organization does not have says so in `reason`.
- `covers` is `organization` or `what_the_person_sees`.
- The verdict is the one of the [vulnerability page](../vulnerability-page.md): `confirmed` also counts an accepted risk, `possible`
  also counts a version not compared yet. `no_evidence` is not proof of being safe, and the answer says so.
- An indicator list has no total, because the page has none: `has_more` says whether to go on.

## Leaked accounts

`mcp_leaked_account_tools.go` is the one file of the AI tools that may read the exposure store. `TestAIAndMCP_DoNotReadTheExposureStore`
names it, and requires the test that plants a password and looks for it in the answer. The built-in assistant treats the result as
restricted data.

## Files

`handler/mcp_reads.go` (`MCPReads`, `SetReads`) and one `mcp_*_tools.go` file per subject; `internal/server/mcp_reads.go` gives
the services. A service that is missing has no tool.
