# Rights for managing AI

- Status: Agreed
- Design: extends [Who can use AI](ai-access-list.md) and the [authorization model](../architecture/authorization-matrix.md)

## Problem

Using AI has permissions and a list. Managing it has none: everything under the
AI settings, the list itself and the connections of all members open only for the
owner and administrator roles. An organization that wants a security lead to look
after AI has to make them an administrator of everything.

## Requirements

**Four permissions**

- **R1.** `ai:settings:read` opens every read of the AI settings: provider, automatic triage, use cases, automatic changes, assistant, masking, queue, the policy for outside AI applications, what an AI application must ask for, allowed applications. The key of the provider is never answered.
- **R2.** `ai:settings:limit` tightens five settings: automatic triage, use cases, automatic changes, assistant, queue. It opens the reads of these five too. It also takes back what was allowed: real data, secrets and evidence for the model, and finding details for applications. Each of these is one press that can only tighten.
- **R3.** `ai:access:manage` changes the list of who can use AI, within R8 to R13. It opens the reads of the list, its search and who used AI lately; no `team:members:read` is needed for these.
- **R4.** `ai:connections:manage` sees the AI connections of every member, ends one, narrows one and stops the details one gets. It allows nothing new. The network address a connection was last used from is not in the answer, except of the caller's own connections; owners and administrators see all.
- **R5.** The five permissions for using AI keep what they open. Their names are in [AI permission names](ai-permission-names.md).
- **R6.** Everything else stays with owners and administrators and asks for the code as today: turning AI on, choosing and testing the provider, masking, allowing real data, evidence or finding details, the policy for applications, what they must ask for, members' requests to allow an application, and the masking preview.

**Tightening**

- **R7.** One server function decides whether a change of any of the five settings only tightens. It compares every stored field. A field it does not know, a value it cannot order and a setting it does not know count as loosening. A field counts also while the setting is off: a wider value stored now would widen it when somebody turns it on.
  - Tighter: off; paused; fewer severities; a lower ceiling; a higher minimum confidence; a lower limit; shorter storage; prompts not kept. "No limit" is the highest limit. A longer or shorter delay of automatic triage is loosening.
  - Whoever has only `ai:settings:limit` gets 403 `AI_LOOSENING_ADMIN` for anything else, and nothing is stored, also when one field of several loosens.
  - The change is written only over the setting it was compared with. Did it change meanwhile, the answer is 409 and nothing is stored.
  - Whoever has only `ai:settings:limit` never becomes the person automatic triage counts by.
  - What asks owners and administrators for the code today keeps asking.
  - A refused loosening is audited once per person, setting and minute, with how often it was tried.
  - Pausing AI is one press for whoever has `ai:settings:limit`: no code, no second question. The page then says who can resume it.

**The list**

For whoever changes it with `ai:access:manage` and is no owner or administrator:

- **R8.** They give at most the level they have on the list at that moment. Who is not on it gives nobody AI. They may still remove.
- **R9.** They change neither their own entry nor that of an owner or administrator.
- **R10.** They do not add a group from the company directory: the directory would decide who comes after. They may remove one.
- **R11.** They do not put a group on the list that they are a member of or that holds an owner or administrator. Taking such a group off is allowed: it only takes away, and an owner or administrator can put it back. The audit log names the group and who did it.
- **R12.** One entry that is not allowed refuses the whole change, "everything the search finds" included. The answer says how many are not allowed. It gives the reasons with their numbers ("3 of 12 are administrators") only when the caller may see all of these people and groups anyway; else only the number.
- **R13.** Adding a person to a team on the list gives AI too: owner, administrator, or `ai:access:manage` within R8 and R9. It asks for the code as today. Whoever may change teams but not this is refused with a sentence that names whom to ask. The person is never added without AI in silence.
- **R14.** Every rule is checked in the transaction that writes, on what is stored then.

**Who can hold them**

- **R15.** The built-in owner and administrator roles get the four. No other role changes at an upgrade, also none that was copied from the administrator.
- **R16.** `ai:access:manage` is a privileged permission: only the owner binds a role with it to a team, giving it asks for the code, and people from outside the organization cannot hold it.
- **R17.** An AI application, an AI agent, an API key and a service account never have one of the four, whatever their person has, also when the stored scopes name it.
- **R18.** Seeing, tightening and ending connections need no entry on the list: that is not using AI.
- **R19.** Reads that `settings:read` opens today (use cases, automatic changes, assistant) stay open for it. The other reads do not open for it.

**Pages**

- **R20.** A page, its menu entry and each button follow the permission the server asks for. Without the permission to change, the page is read-only and says so.
- **R21.** The page of a role shows the permissions for AI as one group and says that the person must also be on the list, with how many of its people are not.
- **R22.** The list says for each person whether their role lets them give findings to AI, and how many people could by their role but are not listed. For a group it says that it depends on the person.

## Edge cases

| Case | What happens |
|---|---|
| Right after the upgrade that brings the four | Owners and administrators pass every route at once, also in a session from before. Permissions cached by the release before are not read, so the pages show at once too |
| The role loses the permission while the page is open | The next request gets 403, nothing is stored; the page says that the permission is gone and becomes read-only or closes |
| Somebody is listed through a team | R8 counts the highest level they have by any way. Removing their own entry leaves the way through the team, and the page says so |
| A manager is listed at a lower level | They give that level at most. Lowering somebody above them to it is allowed; raising is not |
| The manager loses their level while the dialog is open | R14: the change is refused |
| The last manager leaves or loses the role | Owners and administrators always can. The last person with the permission may be removed |
| A change holds people the caller cannot see | Only the number that is not allowed, no reason and no name (R12) |
| A team lead, or somebody with `team:groups:write` only, adds a person to a team on the list | 403 `AI_ACCESS_NOT_ALLOWED`; nobody is added; the answer names up to three people who can (R13) |
| Something goes wrong and AI has to stop now | "Pause AI" stops automatic work at once, also when the last sign-in is old |
| Nobody is on the list yet | Only an owner or administrator can add the first: nobody else has a level (R8) |
| A person in two organizations | Permission, level and entries are read in the organization of the request. The other one answers 404 and counts nowhere |
| An AI application asks for one of the four | The permission is in no scope it can ask for; consent does not offer it; a stored scope that names it gives nothing |
| An API key of an administrator | 403 on every managing route, as for any key |
| A service account | A role with one of the four cannot be given to it; one it got earlier gives nothing |
| A custom role copied from the administrator before the upgrade | Unchanged. Copied after: it has the four, and whoever copies needs to hold them |
| The AI module is taken away | Pages of AI triage close as today. The list and the connections stay: outside applications go on |
| Two people change the same setting | The second gets 409 and sees the new state (R7) |
| A limit is lowered to 0 | Tightening: nothing happens automatically any more. For the assistant 0 means "no limit" and is loosening |

## Permissions and isolation

- Another organization: 404 for its people, groups and connections, and no count.
- What could be abused: giving oneself AI through the list, a group or a colleague's group (R8, R9, R11, R13); widening while pretending to tighten (R7); a race between check and write (R7, R14); an AI giving itself more (R17). Two managers cannot raise each other: neither gives more than they have, and an entry above their own can only be lowered.
- Audit: the events of today, with the permission it was done by. A refused loosening is an entry too (R7).

## Data

- Migration: four permission rows and eight rows for the two built-in roles. No custom role, person or list entry changes.
- Down: removes the four, also from custom roles that got them since.

## Interface

- 403 codes: `AI_LOOSENING_ADMIN`, `AI_ACCESS_LEVEL_TOO_HIGH`, `AI_ACCESS_NOT_ALLOWED`.
- `GET /organization/settings/ai/access` gets `can_give_findings` and `roles` for people, `missing_from_list`, and `may` (the highest level the caller may give).
- `GET /organization/settings/ai/access/not-listed` (`ai:access:manage`): who could give findings to AI by their role and is not listed; with `role`, who holds this role and is not listed, and how many hold it.
- Words: "Give findings to AI", "See AI work and its cost", "Give work to their own AI app", "Read AI knowledge", "Add and approve AI knowledge", "See AI settings", "Pause AI and lower its limits", "Choose who can use AI", "See and end people's AI connections".

## Out of scope

- Members reading AI knowledge: its own change.
- A limit per person or team, and taking work by itself.

## Tests

| Requirement | Test |
|---|---|
| R1, R19 | Each read with only `ai:settings:read`; with only `settings:read`; the key of the provider in no answer |
| R2, R7 | For each of the five and each field: tighter 200, wider 403 and unchanged; a mixed change 403; ten refusals in a minute are one entry with the count ten; pausing on an old sign-in 200; a field added to a setting without a rule fails the build; the setting changed in between 409 |
| R3, R8 to R14 | One test per rule for person, group, search result and team member; the reasons with and without the right to see the people; a team lead refused and the person not in the team; the level taken away between dialog and save |
| R4 | See, end, narrow; allowing an application 403; another organization 404; the address of others absent for a custom role, there for an owner |
| R6 | Each of these with all four permissions and no administrator role: 403 |
| R15 | The routes every built-in role and a custom copy of the administrator may call, before and after the migration |
| R16, R17 | Binding, outside person, scope catalogue, API key, service account, AI agent: refused |
| R20 to R22 | Web tests; the route list fails for a new AI settings or connection route without a permission |
