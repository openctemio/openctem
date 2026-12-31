# Work for the AI agent you connected

- Status: Building
- Design: [MCP server](../architecture/mcp-server.md), [MCP authorization](../architecture/mcp-authorization.md)

## Problem

A person connects their own AI agent. It can read, and write after a confirmation, but nobody can give it a finding, and
nobody sees that somebody else's agent is on the same finding already. Solved when a person can give findings to their own
agent, one agent at a time works on a finding, and work ends when a right it stands on ends.

An *agent* here is an application a person connected over MCP. It is that person's agent and nobody else's. This spec covers
agreeing, giving and stopping. How an agent takes work and answers follows with its own requirements (R21 to R31, scenarios 20
to 34).

## Requirements

**Whose agent, and which work**

- **R1.** Every live connection of a person is an agent of that person, without a registration or an approval of its own. Several sign-ins of one application are one agent. Nobody, an administrator included, sees or gives work to another person's agent.
- **R2.** Work has a kind from a closed list: `check` (is the finding real) and `fix_steps` (how to fix it).
- **R3.** An agent gets a kind only after its person agreed to it, on the page where they allow the connection or later on the page of the connection. What a client asks for in the sign-in never agrees for them.
- **R4.** The scope `mcp:work.take` is on a connection exactly as long as at least one kind is agreed to. Asking for the scope does not grant it. A sign-in or a refresh that is finished after the person changed their mind follows their last word: a refresh that names scopes without `mcp:work.take` gets it back while a kind is agreed to. The one exception is a connection its person allowed for **reading only**: an agreement older than that approval gives it no scope, at the sign-in or at a refresh. A later one does: a kind ticked on the page of the application counts for all of its connections, also those that only read. The agreement stays stored for the other connections of the application, and an application whose connections all only read is given no work.
- **R5.** An agent may say which kinds it can do (`describe_agent`). That switches nothing on. On the page the declared kinds are ticked in advance until the person decided for the first time; a kind declared later is shown without a tick. A kind the agent left out is not offered.
- **R6.** Whether work may send requests to the target counts as yes when the agent does not say. Nothing in the server relies on a "no".
- **R7.** An application may describe itself 10 times in an hour. The next call answers `too_often` and changes nothing. The same words again write nothing.
- **R8.** An administrator can switch work off for one application, or for all applications nobody vouches for, however often one registers. Its open work ends at once, and so does that of an application the platform administrator blocks. A settings page that does not know these switches leaves them as they are.

**Giving**

- **R9.** A person gives 1 to 200 findings of their own view to one of their own agents. A finding they cannot open answers exactly like one that does not exist, before anything else is said about it.
- **R10.** Findings of a pentest, a bug-bounty program, a red-team exercise, an incident or threat intelligence are not given, nor closed ones, nor those whose asset is out of scope. A finding the agent's connection could not open is refused with `AGENT_CANNOT_OPEN`.
- **R11.** Giving changes nothing on the finding and does not change who it is assigned to. It gives no right to scan.
- **R12.** A note has at most 500 characters. One with hidden characters or a secret is refused. Only its giver reads it again; it is never in the audit log.
- **R13.** An agent has at most 1,000 pieces of open work.

**One at a time**

- **R14.** One agent at a time works on a finding for one kind. The next person hears which agent it is, who gave it and since when. This holds also when many ask in the same moment, and between agents of people and the built-in check.
- **R15.** A person may ask on purpose for one independent look beside it, by another application. When nobody is on the finding, that is a normal gift.
- **R16.** Work nobody took for an hour, of an agent that did not ask for work either, gives way to the next agent, the built-in check or an AI analysis of the platform. Its giver is told once, within a minute. No agent can take work yet, so for now all work that was given gives way after an hour. While an agent is on the finding, the built-in check and the analysis answer `AI_AGENT_ON_IT`.

**Ending**

- **R17.** The giver, or an administrator of the organization, can stop work. For everybody else it does not exist. Stopping twice changes nothing.
- **R18.** Work ends at once when the last live sign-in of the agent is disconnected, when the person leaves the organization, and when they take the tick away. A sign-in that ran out does not end work: the person may sign in again.
- **R19.** Normally within a minute, under heavy load within a few, work ends when its finding was closed, deleted, left scope or became one that stays with people (R10); when the person can no longer open the finding, or the agent's connection cannot; and when the person lost one of the three permissions giving needs (`findings:read`, `ai:work:assign`, `ai:work:assign_own`) or can no longer use AI ([ai-access-list.md](ai-access-list.md)). When that cannot be read, the work stays until the next check. It ends whether or not the agent ever asks. This only tidies up: every use of the work asks for the rights again. When there is too much to check at once, the next check goes on where the last one stopped. After 7 days without a sign of the agent it ends without an answer.
- **R20.** Whoever may open a finding sees which agents were given it and how that stands. A reason that says something about the giver's rights is shown to the giver only. The work is not among the AI runs that are read by their id or listed on the finding.
- **R32.** Every end is in the audit log once, with its cause, whoever or whatever ended it, and with the person when one stopped it. A stop is stored first and its entry is written right after, never without the stop. The other entries come normally within a minute, under heavy load within a few. An entry that cannot be written is tried again each time and holds back no other. The entry about a giving names the findings, twenty at most, and how many there were.
- **R33.** With the AI triage module off, nothing is given and an agent describes nothing. What was given can still be read and stopped.

## Acceptance scenarios

1. **Give** (R9, R11): a member gives a finding to their agent. One record is stored, the finding is unchanged, and one audit entry is there, without the note.
2. **Twice** (R14): the same person gives it again to the same agent. The answer is the open record.
3. **Somebody else's agent** (R1): a colleague, and an administrator, name the agent of another person. 409 `AGENT_NOT_CONNECTED`, nothing stored.
4. **Out of sight** (R9): a finding outside the person's assets, one of another organization and one that does not exist give the same 404. Among 200, three such ones are refused and 197 are given.
5. **Stays with people** (R10): a finding of each of the five sources is refused, and so is a closed one.
6. **Declaring is not agreeing** (R3, R5): an agent declares `check`. The page shows it ticked; before the person allows it, giving answers 403 `KIND_NOT_AGREED`. When they refuse the page, nothing is on.
7. **A tick is the agreement** (R3, R4): the person ticks `check`. Only that kind can be given and the connection holds the scope. Without a tick it does not, even when the application asked for it.
8. **A new kind later** (R5): `fix_steps`, declared after the person decided, has no tick.
9. **Too often** (R7): the eleventh description of an hour is refused, and the tenth stays.
10. **Not said counts as yes** (R6): a skill without `touches_target` shows as one that may send requests.
11. **Twenty at once** (R14): twenty people give the same finding in one moment. One record, nineteen times busy.
12. **Beside the built-in check** (R14): an agent and the built-in check start on one finding in the same moment, 50 times. There is always one.
13. **Independent look** (R15): a second application gets it, a third hears busy, and the first application cannot be its own second look.
14. **Silent** (R16): after 61 minutes without a sign of life the next agent gets the finding, the old record names the new one, and the giver has one notice. An agent that asked for its list a moment ago keeps it.
15. **Switched off** (R8): the administrator switches an application off. Its open work ends, giving answers 403 `AGENT_WORK_OFF`, and saving the settings from an older page keeps the switch.
16. **Unverified, registered twice** (R8): one switch covers both registrations.
17. **Stop** (R17): a colleague and another organization get 404, the giver and an administrator can.
18. **Disconnect** (R18): with a second sign-in of the same application the work stays; when that one ends too, so does the work, and the agreement is gone.
19. **The sweep** (R19): work on a finding that was closed, deleted, or left scope, and of a person who left, ends with its reason. After 7 days without a sign of the agent it failed with no answer; work of an agent that showed up two hours ago stays, however old it is.
35. **A right is gone** (R19): the asset is taken from the person, their role loses `ai:work:assign_own`, `ai:work:assign` or `findings:read`, or they are taken off the list of who can use AI. The agent never asks. Within a minute the work ends with `no_access`, and a colleague can give the finding to their agent.
36. **It became a pentest finding** (R19): the work ends.
37. **Blocked for the platform** (R8): the open work of the application ends in the same moment, that of other applications stays.
38. **Every end is recorded** (R32): stopping, unticking, disconnecting, leaving, closing, leaving scope, deleting, giving way and switching off leave one entry each, with the cause and without the note.
39. **A sign of life in the same moment** (R16, R19): work whose agent shows up while it is being ended for silence stays.
40. **A thousand** (R13): with 995 open, twelve gifts in one moment make five.
41. **The module is off** (R33).
42. **The last word counts** (R4): the person takes the tick away while a sign-in they allowed, or a refresh, is not finished yet. The connection comes out without the scope.
43. **Beside an analysis** (R14, R16): somebody starts an AI analysis of the finding. While the agent is there the answer is `AI_AGENT_ON_IT`; after an hour of silence the analysis starts and the old record names it.
44. **By its id** (R20): a colleague and an administrator read the run of ended work by its id. 404.
45. **A refused entry** (R32): the audit log refuses one entry. The others are written, and that one is there once when it is accepted again; an entry about a stop still names who stopped it.
46. **Many stops at once** (R32): five people press Stop on the same work while the server has few connections to its database. All are answered, the work is stopped, and there is one entry. When the stop cannot be stored, there is none.

## Permissions and isolation

- Who may do it: giving needs `findings:read`, `ai:work:assign` and `ai:work:assign_own`; every role that may ask AI about a finding has the last one. The person must also be on the list of who can use AI, owners and administrators too; otherwise 403 `AI_ACCESS_REQUIRED`. Agreeing and listing one's own agents: any member, for their own connections, with a recent sign-in when the organization asks for one. Browser sessions only: an API key and an agent's own token are refused.
- Data scope: checked in sets, as the finding list does, for the person and for the connection.
- Another organization: 404 for a finding and for work; an agent connected in one organization does not exist in another.
- What could be abused, and what stops it:
  - An application talks itself into work: only the person's tick counts, and a client id is not trusted, so an administrator can switch off all unverified ones together.
  - A stolen agent token gives, agrees to or stops work: those routes take no token of an application.
  - A note that carries orders or a secret to an outside program: length, hidden characters and secrets are checked.
  - Finding out what exists: who cannot open a finding never hears who is on it.
  - Work outlives a right: the end of a connection ends it in the same transaction, for every way a connection can end. The other rights are asked again every minute, for the person by name: the job has no signed-in caller, and never reads as one.
  - Work keeps a finding from everybody else: it ends with the rights it stands on, whether its agent asks or not.
- Audit: `ai_work.given` (one for each giving), `ai_work.stopped` (one for each piece that ended, with the cause; normally within a minute when no person stopped it), `mcp_agent.kinds_agreed`, `mcp_agent.described`.

## Data

- Migration: tables `ai_run_handoffs` and `mcp_connection_work`; column `ai_runs.independent` (constant default, no rewrite); the index for one run in flight is rebuilt concurrently in two halves, and the older one goes only when both are valid; permission `ai:work:assign_own`. A trigger on `mcp_oauth_grants` runs only when a grant is revoked.
- Going back: undoing the migrations is refused while work is open, before anything of agent work is taken away; newer migrations are already undone by then. Starting the older version on the newer schema is not refused: the work stays open, and the older version's own AI check of those findings is refused.
- Existing data: unchanged. No connection has agreed to anything, so nothing can be given until a person ticks a kind.
- Size: at most 1,000 open pieces of work for each connection.

## Interface

- `GET /api/v1/mcp-access/my-agents`, `PUT /api/v1/mcp-access/my-agents/{client_ref}/kinds`
- `POST /api/v1/agent-work`, `POST /api/v1/mcp-access/work-items/{id}/cancel`, `GET /api/v1/findings/{id}/agent-work`
- Consent: `work.kinds` of the request, `kinds` in the approval. Absent: what was agreed to before stays.
- Settings, AI assistants (MCP): `no_work_clients` (none) and `no_work_unverified` (off).
- MCP tool `describe_agent`: only on a connection a person made.

## Out of scope

- Taking work and answering, questions to the person, a call to the agent when work waits, and the pages: later slices.
- Sharing an agent between people, and an agent of the organization.
- Weakness classes an agent names are a hint for the person, never a filter.

## Tests

All in `internal/server` unless named otherwise.

| Requirement | Test |
|---|---|
| R1, R2, R9 to R13 | `TestAIAgentWork_Give`; limits also in `pkg/domain/aiagentwork` |
| R3 to R7 | `TestAIAgentWork_KindsAreAgreedByThePerson`, `TestAIAgentWork_TheScopeFollowsTheAgreement`; `pkg/domain/aiagentwork` |
| R8 | `TestAIAgentWork_SwitchedOffByTheAdministrator`, `TestAIAgentWork_EndsWithTheRightItStandsOn` |
| R13 | `TestAIAgentWork_AThousandAtMost` |
| R14 to R16 | `TestAIAgentWork_OneAtATime`, `TestAIAgentWork_BesideThePlatformsAnalysis`, `TestAIAgentWork_TheNoticeOfTheSweepIsNotLost`; `TestAICheck_EvidenceDecidesWhatIsPossible_DB` |
| R16, R19 | `TestAIAgentWorkRace_*` in `internal/infra/postgres` |
| R19, R32 | `TestSweep_*` in `internal/app/aiagentwork`, `TestAIAgentWorkRace_TheTimeOfTheSweepIsOver` |
| R17 to R20 | `TestAIAgentWork_Stops`, `TestAIAgentWork_EndsWithTheRightItStandsOn`, `TestAIAgentWork_AgeCountsFromTheLastSign`, `TestAIAgentWork_ARunIsNotReadByItsID` |
| R32 | `TestAIAgentWork_EveryEndIsInTheAuditLog`, `TestAIAgentWork_ARefusedAuditEntryComesLater`, `TestAIAgentWork_ManyStopsWithFewConnections`, `TestAIAgentWork_AStopThatIsNotStored`, `TestAIAgentWork_TheSweepBesideAStop`, `TestAIAgentWork_TheEntryOfAGivingNamesTheFindings` |
| R19 and the list of who can use AI | `TestAIAgentWork_OnlyForWhoCanUseAI`; `TestMayHaveWorkTaken_AsksTheListOfWhoCanUseAI` in `internal/app/mcpoauth`; `TestSweep_WhatCannotBeReadEndsNothing` in `internal/app/aiagentwork` |
| R33 | `TestAIAgentWork_FollowsTheModuleSwitch` |
| Migrations | `TestMigrationAIAgentWork_*` in `tests/integration` |
