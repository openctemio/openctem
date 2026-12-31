# Vulnerabilities, threats, knowledge and figures for a connected AI application

- Status: Building
- Design: [What the read tools send](../architecture/mcp-tools/reads.md), [MCP server](../architecture/mcp-server.md)

## Problem

A person asks their AI application "does this CVE touch us", "what is new that threatens us", "how do we do this here" or
"how did the program do this month". The console answers all of it. The application cannot, so it guesses or sends the person away.

## What changed since the first design

- Reading follows the person's role with one scope (`mcp:read`), so these tools bring no scope of their own.
- Most tools are not in the tool list. `find_tools` finds them and `read_with` runs them. Only `get_vulnerability` is in the list.
- `list_active_cves` stays as it is. `list_vulnerabilities` has all filters of the page.
- Answers of a check of many findings are not here. They come with that feature's own tools.

## Requirements

- **R1. The page's answer.** Each tool asks the service its page asks, as the person: same organization, same assets, same groups,
  same campaigns, same private programs. It needs the permissions and the module of that page.
- **R2. What AI may not see stays out.** Findings of campaigns kept from AI are not named, linked or counted per vulnerability.
  A list that had to leave a row out says `some_left_out`, without a number.
- **R3. One vulnerability.** `get_vulnerability` takes a CVE or an advisory id. It says whether the organization is affected, what is
  known about the vulnerability, the parts and versions found, what to upgrade to, and a page of affected assets. When nothing was
  found it says that this is not proof of being safe.
- **R4. Threats.** `list_threats` and `get_threat` give the emerging threats with their state, score, recommended action and affected assets.
- **R5. Threat intelligence.** `list_indicators` gives the indicators and where they matched; `list_threat_actors` the known groups.
- **R6. Knowledge.** `search_knowledge` returns approved passages with folder, file and date, from folders of the whole organization
  or of the person's own teams: text the page shows to the same right. Folders marked restricted are never sent, whoever asks.
- **R7. Figures.** `get_program_figures` gives the figures of the insight pages. Every answer says when it was calculated, for which
  days, and whether it covers the organization or what the person may see. A figure that was not measured is `null`, never 0.
  The riskiest findings of the summary are not sent: `list_findings` has them.
- **R8. The internal AI's answer.** `get_ai_answer` gives the verdict, severity, state and dates for one finding, `list_ai_questions`
  what the person asked. The AI's own words can repeat evidence, so they follow the rules of a finding's description:
  the same consent, limit and kinds of finding, for a leaked secret only what R40 of [the details](mcp-finding-details.md) allows, and the same data taken out.
  Over the limit the verdict still comes, without the words. The list has no search: the one of the page also looks at what is not sent.
- **R9. Leaked accounts.** `list_leaked_accounts` gives account names with counts, states and dates. Never a password, never where it
  leaked, never a type of secret. It needs `findings:credentials:read` and its own module.
- **R10. No people.** Names, addresses and notes of the organization's people are not sent, also not the owner of an affected asset.
  An account name in R9 is the one exception.
- **R11. Bounded.** A list has pages. A list inside an answer has at most 25 rows, its total and `truncated`. A trend
  keeps its first and last day and days spread between them.
- **R12. Read only.** None of these tools changes anything.
- **R13. Our own assistant.** It has the same tools, with the same limits. `get_vulnerability` is one tool for both. Leaked accounts
  count as restricted data for its model, everything else as internal.

## Acceptance scenarios

1. **Same as the page** (R1, R3, R7): given a person who sees one of two affected assets, then the tool and the page both count one.
2. **Right missing** (R1): given a connection without the permission, then `permission_denied` and none of the data.
3. **Other organization** (R1): given a threat, indicator, group, account or file of another organization, then it is in no answer, and
   asking for it by id answers `not_found`.
4. **Hidden campaign, private program, foreign asset** (R1, R2): given a finding of each with the same CVE, then `get_vulnerability`
   neither names nor counts them.
5. **Campaign kept from AI** (R2): given a member of that campaign, then its finding is in no answer; the console still shows it to them.
6. **Not affected** (R3): given a CVE nobody has, then the verdict is `no_evidence` with the sentence about what that means.
7. **Knowledge** (R6): given files in an open folder, a folder of the person's team, a folder of another team and a restricted folder,
   then only the first two are found, also for an administrator.
8. **Not measured** (R7): given no fixed finding, then the time to fix is `null`.
9. **Part of the organization** (R7): given a person who sees some assets, then the trend and the program section say why they are not there.
10. **AI answer without details** (R8): then the verdict is there, no word of the reasons, and the answer says why.
    With details allowed the reasons come without the password and address the AI repeated; for a leaked password they do not come.
11. **Leaked accounts** (R9): then the account name and counts are there, the password, source and type are not.
12. **Text with orders** (R1): given a title, file or account name that gives the AI orders, then it comes as data under
    `untrusted_data` and nothing changes.
13. **Empty and full** (R11): given no row, the list is empty and not an error; given 60 rows, the page has its limit and the total.

## Out of scope

Answering a threat, adding an indicator, asking the internal AI, writing knowledge, revealing a secret, checks of many findings.
