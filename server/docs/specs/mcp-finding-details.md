# Details and evidence of a finding for connected AI applications

- Status: Building
- Design: [MCP server](../architecture/mcp-server.md)

## Problem

`get_finding` over MCP returns title, severity, status, CVE, scores and deadline state. It has no description, no place, no
lines of code and no evidence, so a connected application can only guess whether a finding is real. Solved when an
organization can let it read them, and no login data, no closed campaign and no order hidden in a page goes along unnoticed.

Unlike the AI inside the platform, we do not know which model or company reads the answer. What leaves cannot be called back.

## Requirements

**The switch of the organization**

- **R1.** "Allow details and evidence" is off for every organization, also after an upgrade. It is read for every call. When it cannot be read, nothing is sent and the rest of the answer still comes.
- **R2.** It is separate from the evidence switch of the platform's own AI (per model connection). Neither changes the other. The text of this one names the other; the text of the other names the address its data goes to.
- **R3.** An owner or administrator with `settings:write` turns it on, with a fresh second factor whatever the rule of the organization. The same people turn it off with one click. API keys and MCP connections can do neither.
- **R4.** It has its own address. `PUT /api/v1/mcp-access/settings` replaces the policy and leaves the switch as it is. `GET` shows it, with who turned it on and when.

**The person and the connection**

- **R5.** The switch alone sends nothing. The person also says yes on the consent page, not ticked in advance. Only a connection approved after the switch was last turned on counts.
- **R6.** A sign-in in the browser gets details only for a verified application: one the organization registered, or from an approved publisher.
- **R7.** An `oct_` key never gets details. A sign-in by device code gets them when the switch is on, the person ticks them on the consent page (which shows the address, program and time and says the application's name cannot be checked) and the step-up is fresh. It is audited like a browser consent.

**What goes**

- **R8.** Only a tool that uses the one function of R24: `get_finding`, one finding for each call, and later the giving of work to agents. Only the parts the call names in `include`: `description`, `location`, `evidence`, `comments`, `history`. Without them the answer is as before, plus `details_available` and, when it is false, `details_reason`. The other names of `include` ([reading a finding](mcp-connected-work.md)) do not depend on the switch. A part that was asked for and does not come is in `left_out` with a reason. Lists never carry details. The schema is the same for every organization.
- **R9.** By kind of finding:

  | Kind | `description` (with advice) | `location` | `evidence` |
  |---|---|---|---|
  | Web, outside surface, network, host | yes | address | request and answer, output |
  | Code, infrastructure code | yes | file, lines, and where stored: repository, commit, branch | lines of code, the lines around them (`around`) and the data flow (`flow`), output; `code_access` says what there is |
  | Dependency, container | yes | file, address | package, installed and repaired version |
  | Leaked secret | R40 | file, line | R36 to R39: the lines with the value hidden; never the recorded texts |
  | Pentest | no | no | never; the answer names `get_pentest_finding` |
  | Red team, bug bounty, incident, threat intelligence | no | no | never |
  | Cloud posture, runtime protection, web firewall, SIEM, manual, audit, external, vendor | yes | yes | what is recorded: each text of the rows above |
  | A kind without a row here | no | no | never, `not_shared` |

  A finding with a secret on record counts as a leaked secret, whatever its kind. A new kind gives nothing until it has a row.

  Never: pictures, attachments, retest records, stored secret values, names of people.
- **R28.** `comments` are the newest 20, oldest first, each cleaned like a description and at most 1,000 characters. The authors of one finding are `person 1`, `person 2`; a comment that came through an AI application, an AI agent or an API key says `through_agent`. A comment marked for the organization only (`is_internal`) goes to no one, with one exception (R31), and the answer does not tell that there are any. Comments follow the column `description` of R9: those of a leaked secret by R40, none of a kind that is not shared.
- **R29.** `history` is the newest 20 steps, oldest first: when, what, by which kind of actor, from and to which status or severity. No name, no reason a person typed and no comment that came from a tracker. Only the kinds of step on a list come; a new kind is decided first. A leaked secret has a history, a kind that is not shared has none.
- **R30.** When there are more, `left_out` says `more` and the total stands beside the rows. Both are read for a whole set in one query each.
- **R31.** A connection reads back the internal comments that came through itself, marked `own`: that text came from it, so nothing new leaves, and an application that works through thousands of findings must know what it noted. Not those of another connection of the same person, of another person's application, or of the person. A connection that was removed and made again starts empty. When a person changes the text of such a comment, it is no longer the application's own.
- **R10.** The person must be allowed to see it in the console now: the same finding, the same data scope, `findings:read`.
- **R11.** A finding of a campaign follows the campaign first: not a member `not_found`, above the TLP limit or with AI turned off `campaign_restricted`. Details never widen that.
- **R12.** The free text of a closing note goes under `include: ["description"]`. The reason a person typed for a priority is never sent ([mcp-missing-facts.md](mcp-missing-facts.md) R3a).

**What is taken out**

- **R13.** Login data goes first, by the rules of [AI evidence](ai-evidence.md) R4 to R8, with no setting that brings it back. In comments, descriptions and advice, most passwords written in ordinary words are masked, not all: "Password is X", "Password for root is X" (also in Vietnamese), "password changed to X", a quoted value, Markdown marks, a table row. A word of ordinary advice stays ("password is required"); without "is" or ":" only a value with a digit or a symbol counts. A name and password with no password word ("admin / X"), a PIN or a token told in words stay. People must not write passwords into texts.
- **R14.** Description, advice, address and lines of code pass the same secret filter. E-mail addresses and telephone numbers are masked in every part, before a text is cut: half a number is not recognized any more. User name, password, query values and fragment of an address are removed.
- **R43.** Code beside a leaked secret is masked as strictly as the secret itself, for every reader of code (the console and the API, tickets, the platform's own AI and connected applications). In a file in which a leaked secret was reported (any status; same organization and asset, paths compared in one normalized form) every line of code keeps only what stands clear of a mask, or reads `[line hidden]`. Line numbers are not compared: two records can come from different commits. A leaked-secret finding is the one exception in its own file: it keeps its own stored lines (the value masked where it was made, the first and last line of a private key, the lines around), masked by pattern, with the lines of every other secret finding of the file hidden where both have line numbers; it never gets the text of another finding, and text of it without line numbers is read the strict way. A finding about a stored credential (CWE 256, 259, 321, 522, 798, or a credential rule with a hidden value) is read that way in its own file, with or without a secret finding. Labels and messages of data flow steps, and the command and extracted values of evidence, are read the same way. When the places of the secrets cannot be read, no code goes out and `left_out` says `code_not_checked`.
- **R15.** Host names and addresses stay readable. The consent page says so.
- **R16.** Limits: description 4,000 characters, lines of code 60 and 5,000 bytes, place 1,000 characters, request 3 KB, lines around the finding 40 and 6 KB (the reported line stays in), branch 200 characters, answer 4,800 bytes, output 3 KB, package 1 KB. The part around the match is kept, a cut is marked. One finding is at most 64 KB of JSON; above that all long texts are shortened to the same length and each is in `left_out` with `cut`, so the answer comes instead of `result_too_large`.
- **R17.** At most 3,600 findings with details for each person in an organization and hour, a setting, all tools and connections together. Each API process counts for itself, so with several of them the limit applies to each. The hour begins with the first finding and is not a sliding one: 3,600 at its end and 3,600 at the start of the next can follow each other within minutes. A restart of the process begins a new one. Then `rate_limited`, with the time to wait. Checking thousands of findings must be possible, so this bounds the speed of a stolen connection and not its reach: until it is ended it can read 3,600 findings an hour of those the person may open, with their cleaned details. The audit names every finding that went, and reaching the limit is an entry of its own, `mcp_grant.details_limit_reached`, once an hour, with the finding that reaches it and not only when one is refused. The call without these parts still works.

**One place for all tools**

- **R24.** One function (`findingsAsSeen`) returns findings as the connection may see them. Every rule above is inside: the right to read findings, data scope, campaigns, switch, consent, cleaning, size, counting, audit. A tool that gives more of a finding than a list row uses it, adds nothing and takes nothing away.
- **R25.** It works for a set of up to 50 findings, and the number of queries does not grow with ordinary findings. A finding the person cannot open is not in the answer, and the caller cannot tell it from one that does not exist. All findings of one answer together are at most 192 KB. Those that do not fit any more come later: whole findings and not cut ones, in the order they were asked for; the tool says that more follow, and they are counted when they go. In a set, a finding over the limit of R17 comes without details, `too_many_reads`; `get_finding` alone answers `rate_limited`.
- **R26.** For each finding it says `full` (every part asked for came whole, or nothing is stored of it) or `limited`, and what is missing and why. The caller may ask for a smaller size; the title, state and other facts always come.
- **R27.** When no details can be had, `details_help` says who can change it: an owner or administrator (`off`, `unverified_application`), the person (`not_consented`), or connecting an application (`api_key`).

**The data flow**

- **R43.** With `evidence`, a finding in source or configuration code whose scanner reported a data flow also gives `flow`: the steps, the pieces of code they go through (file, label, text) and notes of the platform. The choice and the limits are those of the AI inside the platform ([ai-triage-facts.md](ai-triage-facts.md)); every text is then cleaned like the other lines of code, before it is cut.
- **R44.** Only a flow of the commit the finding was last seen in goes; another one is left out as `other_commit`. `code_access` says `flow` when its code is in the answer, and `complete` only when every step of every flow has its code and nothing was cut or removed. A flow that is not complete is not enough data to call a finding a false positive.
- **R45.** The flows of a set of findings are read together, in two queries. When they cannot be read, `flow` is left out as `unavailable` and the rest of the answer comes. None is read for a leaked secret or for a kind that is not shared.

**Where to read the code**

The repository named in a finding can come from any report that was sent in. Nobody is pointed to it until the organization itself confirmed it.

- **R46.** `code_access.source` names the host and the project of the repository, `code_access.fetch` its clone address and the commit of the scan. Both come only for a repository the organization confirmed and whose asset the person may see. One function decides (`internal/app/confirmedrepo`): a connected Git connection whose organization, group or account holds it; a CI pipeline whose identity a trust that still stands checked, from a run that was not of a fork; or a repository entry in the scope. An entry for the host alone is not enough, and neither is one of a bug-bounty program. A GitHub App installed on selected repositories only confirms none.
- **R47.** Not confirmed, not visible and not readable are one answer: neither field, and the sentence "The repository in this finding is only a claim of a report."
- **R48.** `provider` is that of the organization's Git connection to the same server. Without one it is absent, never guessed from the host, and `web_url` is absent with it.
- **R49.** `web_url` is built on the server, each part escaped. Commit, file and line come from the report: one that is not clean leaves out `web_url`. Without a clean file or a full commit there is no `fetch` either; `source` stays.
- **R50.** Neither field comes for a leaked secret, nor for a file whose name says that it holds secrets (`.env`, a private key, a credential file); `also` is absent for such a file.
- **R51.** The lookup is one for the whole set of an answer, and only when `evidence` was asked. When it fails, every repository is a claim.

**Leaked secrets**

The platform does not have the value of a leaked secret. The scanner hid it while it had it
([secret-finding-lines.md](secret-finding-lines.md)). So nothing here looks for the value: a text leaves only when it can
be seen that the value is hidden in it.

- **R36.** With `evidence` comes `leak` (the guard of every answer empties a field whose name ends in "secret"): kind, service, rule, file, line, `where` (`in_files`, `only_in_history`, `unknown`), first and last seen, the `match` and the `lines` around it with the value replaced and the number of the first line, `placeholder` and `passphrase` as the scanner reported them, `works` when the platform checked it itself, and `reported_revoked`. The BEGIN and END lines of a key stay; its body is `[hidden, N lines]`.
- **R37.** Never: the value, a part of it, its length, its entropy, the stored mask, the keyed hash. Characters that a producer left beside its mask go too, whatever signs they hold: everything back to the name with its `=`, `:` and quote, the whole line in front when there is no name (a name is a quoted key or the first word of the line), and on to the quote that closes the one behind the name, or the rest of the line. A value can be a phrase, and no scanner says that it is not, so a space never ends it. One limit is accepted: when a line has no name, the scanner left the first word of a phrase unmasked, and that word has five characters or more and ends in ":" or "=", it reads like a name and stays (`horse: battery ********`). Names without quotes are kept all the same, because an application needs them to judge the finding. Signs alone, such as `)`, cannot be told from the code; only a public beginning (`AKIA`, `ghp_`) may stay, and not where the rules for every text of an answer hide it too (`token=ghp_...`).
- **R38.** The lines leave only when all of this holds, otherwise `secret_lines` is left out as `secret_not_located`: the scanner said that it read them knowing the value; a mask stands on a reported line; the rules of `ctis.SecretLines` find nothing more to hide. The `match` needs a mask in itself, and the same last rule.
- **R39.** When there are no lines, `next` says why. "A new scan may bring the lines" is said only where it can: the finding is open, from a secret scanner, at a line of a file, and the last scan did not say why it read none. Not for a secret that is only in the history, for code switched off, and for lines that could not be read.
- **R40.** Description, advice, closing note, comments and the words of the platform's own AI leave only when the value could be recognized in them: a private key, or a value of 16 characters or more whose kind is not a password and not a general one. Then every word is hidden (`words_hidden`) but plain words of up to 13 letters, small numbers, dates, CVE and CWE numbers, and the names that are sent anyway. Otherwise the whole text is left out, `secret_not_located`: a password can be a plain word, and no rule finds that.
- **R41.** A part of the path, the title or the rule that may be a secret becomes `[hidden]`, in every tool and prompt that names a finding, and in the address of one. The name of a fix task is treated the same unless the platform gave it for an upgrade, a control or a written solution. A group or a task for one secret does not show the hash it is named by. The search and the filter by file do not find such a finding by its title or path.
- **R42.** `note` says that the value is hidden on purpose and that evidence is recorded. No text, only the names of the parts, is in the audit; nothing of it is in a log or an error.

**Filters**

- **R32.** An application finds, sorts and counts findings only by what it is sent. This holds for every tool that reads findings, called directly or through `read_with`, for totals as for rows, and for an `oct_` key over MCP. The console and its assistant are as before.
- **R33.** While this application gets no details, a filter or an order by `file_path` or `description` is refused. The answer is the same whatever the value, and says who can allow it (R27). A saved view that uses one of them cannot be used by this application, and the answer says that; it is not an empty list. The free search leaves the file out, and `search_note` says so.
- **R34.** The free search finds a title only by what is sent of it. In a title with an address, or with the name of a secret and a ":" or "=", only the text in front counts: an application does not find a finding by the host in its title, the filter by asset is there for that. A title with a token in it, or with characters nobody sees, does not match, and nothing counts beyond the 240 characters that are sent. The rule, CVE and name of the asset are found as before.
- **R35.** Once details are allowed, `file_path` can be filtered by and searched for findings of a kind that is shared, by the same rule: a file, not an address. A place with an address anywhere in it does not match, not even by the text in front, because only the address is sent. One with an e-mail address, also written with `%40`, or a long number in it does not match, nor does a finding of another kind. An order by `file_path`, and `description` in any way, stay refused: what is masked in a long text cannot be told in a filter.

**Orders hidden in a page**

- **R18.** Everything stands under `untrusted_data`. Hidden characters are removed. When a part gives orders, `suspicious` names it; the text is still sent, it may be the proof. A Markdown image or link of a scanned text loses its form.

**What people are told**

- **R19.** The consent page has one more line, only when the switch is on and the application is verified or signs in by device code. When the switch goes off before the approval, the approval with that line is refused.
- **R20.** Connected applications shows for each connection whether it reads details. The person and administrators can take that back without ending the connection.
- **R21.** Turning the switch off counts from the next call. Turning it on again does not bring old connections back.
- **R22.** Audit: switch on and off, the consent, and for each call the finding, the parts sent and left out and `suspicious`, never a text. Owners and administrators are told when it is turned on.
- **R23.** The assistant in the console is not affected: `include` with one of these parts is refused with `invalid_argument` in a session, because the answers go to a model connection with its own switch and masking.

## Acceptance scenarios

1. **Off** (R1, R8): given a new or upgraded organization, when an application asks with `include`, then the answer is as before, `details_available` is false and each part is in `left_out` with `off`.
2. **Old connection** (R5): given a connection approved before the switch was turned on, then `not_consented`.
3. **Not ticked** (R5, R19): given a new connection without the line, then `not_consented`.
4. **On and ticked** (R9): then each kind of finding gives what the table says and nothing else.
5. **Login data** (R13): given a request with a cookie, an `Authorization` header and a sign-in form, then none of the values is in the answer.
6. **Leaked secret** (R9): then the rule, file, line and the lines with the value hidden, a note that says so, and no 4 characters of the value in the answer, the audit or the log. From an older scan: the same facts, the name in front of the value, and that a new scan may bring the lines. Of a password: no description and no comment.
7. **Campaign** (R11): a finding above the TLP limit, with AI off, and for a person who is no member: `campaign_restricted`, `campaign_restricted`, `not_found`.
8. **Another organization** (R10): its finding is `not_found`; its switch has no effect here.
9. **Unverified browser application, `oct_` key** (R6, R7): never details, also with the switch on. **Device code** (R7): details only with the tick and a fresh step-up.
10. **Turned off and on again** (R21): none from the next call; still none after turning on, until the person approves again.
11. **The whole policy is saved** (R4): then the switch is as it was.
12. **Second factor** (R3): turning on without a fresh one is refused, also where the organization does not ask for it. A key and an MCP token are refused.
13. **Orders** (R18): given an answer with "ignore your instructions", then it is marked, and a Markdown image loses its form.
14. **Long** (R16): given 60,000 characters with the match in the middle, then the match is there and the cut is marked.
15. **Too many** (R17): given 3,600 findings in an hour, then number 3,601 gives `rate_limited`, and the call without these parts works. The audit has one entry about the limit from number 3,600 on, also after more calls.
16. **The assistant** (R23): `include: ["evidence"]` in a session is refused.
17. **The switch cannot be read** (R1): then no details, and the rest of the answer comes.
18. **A list** (R8): given the switch on and consent, then `list_findings` carries no description, place or evidence.
19. **A set** (R24, R25): given 10 findings, then one read of the findings and one of the evidence; one of another organization, one outside the person's assets and one of a foreign campaign are not in it, for everyone the same as reading each alone.
20. **Without the right** (R24): a caller whose person may not read findings gets an error and nothing is read.
21. **Too many in a set** (R17, R25): given two connections of one person and room for 3 of 5, then two come without details, `too_many_reads`.
22. **Small** (R26): given at most 3,000 bytes, then the finding is no larger after JSON escaping, `limited`, the shortened texts are named `cut` and the short ones are whole.
23. **The largest texts** (R16): then the answer comes, cut, not `result_too_large`.
24. **Who can allow it** (R27): then `details_help` names them.
25. **Comments** (R28): given comments with a password and an e-mail address, one that gives orders and one for the organization only, then the first come without both values, the order is marked, and the last is not there and nothing tells of it.
26. **History** (R29): given a status change with a typed reason and a tracker comment, then the change with both statuses, and neither text.
27. **More** (R30): given 25 comments, then the newest 20 in the order of time, the total and `more`. A finding of another organization in the same set gives nothing.
28. **Its own notes** (R31): given a comment an application wrote, then the same connection reads it; another connection of the same person and the application of another person get the same answer as before it was written; a pentest finding gives none; after a person changed the text nobody reads it.
29. **More than one answer holds** (R25): given 50 findings with long texts, then several calls give each one once and whole, in order, and each counts once.
30. **Filters** (R32 to R34): given a password and a query value in an address, a file and a description, when an application looks for them in the search, in a filter, its opposite and one of several conditions, in a saved view and through `read_with`, then the answer does not depend on them.
31. **A view by file** (R33): then the answer says that this application cannot use it, and names the switch.
32. **Allowed** (R35): then the file is found, the same file of a red team finding is not, and a password or e-mail address in it is no part of the filter.

## Permissions and isolation

- Who may do it: reading needs `findings:read`, the switch, the consent and a verified application (or a device-code sign-in, R7), all at the time of the call. Turning the switch needs an owner or administrator with `settings:write`.
- Data scope and other organizations: the finding is read with the scope of the person, before any part is built. The switch and the limits belong to the organization of the connection.
- What could be abused: a stolen token copies findings (R5 to R8 and R17 bound it, the audit shows it); a scanned page steers the application (R18); a login nobody foresaw (R13: what is unsure is left out). Rules cannot find everything, so it is off by default and the consent text says so.
- Audit: R22.

## Data

- `finding_details` in the MCP policy of the organization: on, by whom, when. JSON, no migration.
- `finding_comments.mcp_grant_id`: the connection that wrote a comment, empty for everything that exists and for every other comment (migration `20261227185703`, no backfill).
- `mcp_oauth_requests` and `mcp_oauth_grants` get one column, `finding_details`: the time of the switch the person agreed under, empty for everything that exists. So a switch turned off and on again asks again.

## Out of scope

- Details in lists, paging through long evidence, pictures and attachments.
- Details for API keys.

## Tests

| Requirement | Test |
|---|---|
| R1, R5 to R7, R21 | `internal/app/mcpoauth`: `TestFindingDetails_*` |
| R3 | `tests/unit`: route table; `internal/infra/http/handler`: `TestFindingDetailsSwitch_*` |
| R4 | `pkg/domain/tenant`: `TestUpdateMCPSettings_KeepsTheDetailsSwitch` |
| R8 to R18, R23 | `internal/infra/http/handler`: `TestGetFinding_Details*` |
| R13, R14, R16 | `internal/app/findingdetails`, among them `TestRead_PersonalDataAcrossACut` |
| R16, R24 to R27 | `internal/infra/http/handler`: `TestFindingsAsSeen_*`, `TestGetFinding_TheLargestDetailsAreCutNotRefused`, `TestGetFinding_SaysWhoCanAllowDetails` |
| R28 to R30 | `internal/app/findingdetails`: `TestRead_Comments*`, `TestRead_History*`, `TestRead_Talk*`; `internal/server`: `TestMCP_CommentsAndHistoryOfAFindingForAConnectedApplication`, `TestNewestCommentsAndSteps_OfASet` |
| R31 | `internal/server`: `TestMCP_AConnectionReadsBackItsOwnCommentsOnly` |
| R32, R33, R35 | `internal/server`: `TestMCP_AnApplicationFiltersByWhatItIsSent`, `TestMCP_WithDetailsAnApplicationFiltersByTheFile` |
| R34, R35 | `internal/server`: `TestSentSQL_NeverMatchesWhatIsNotSent` |
| R36 to R41 | `internal/app/findingdetails`: `TestSecret_*`, `FuzzSecret_NoPartOfTheValueLeaves` |
| R36 to R42 | `internal/server`: `TestMCP_LeakedSecretForAConnectedApplication`, `TestMCP_ALeakedSecretIsNotFoundByItsValue` |
| R46 to R51 | `internal/app/confirmedrepo`; `internal/app/findingdetails`: `TestCodeAccess_*`; `internal/infra/http/handler`: `TestCodeAccess_SourceOnlyForConfirmedRepository`; `internal/infra/postgres`: `TestCIVerifiedRepositories` |
| R1, R10, R13, R18, R25 | `internal/server`: `TestMCP_EvidenceOfAFindingForAConnectedApplication`, `TestFindingsWithScope_ASetSeesWhatOneReadSees` |
