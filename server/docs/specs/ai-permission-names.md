# AI permission names

- Status: Building
- Design: extends [Rights for managing AI](ai-rights.md)

## Problem

The permissions for AI carry names from the time when AI only triaged findings
(`ai_triage:trigger`, `ai_work:take`, `ai_knowledge:read` and others), in five
different shapes. Somebody who reads a role, an API key or a refusal cannot tell
which of them belong to AI or what one allows. They get one shape, `ai:<thing>:<verb>`.

## Old name, new name

| Old name | New name | What it allows |
|---|---|---|
| `ai_triage:trigger` | `ai:work:assign` | Give findings to AI |
| `ai_work:take` | `ai:work:assign_own` | Give work to their own AI app |
| `ai_triage:read` | `ai:runs:read` | See what AI read and what it cost |
| `ai_knowledge:read` | `ai:knowledge:read` | Read AI knowledge |
| `ai_knowledge:manage` | `ai:knowledge:manage` | Add and approve AI knowledge |
| `ai_settings:read` | `ai:settings:read` | See AI settings |
| `ai_settings:limit` | `ai:settings:limit` | Pause AI and lower its limits |
| `ai_access:manage` | `ai:access:manage` | Choose who can use AI |
| `ai_connections:manage` | `ai:connections:manage` | See and end people's AI connections |

Each pair is one permission. Nobody gains or loses a right.

## Requirements

- **R1.** One package (`pkg/domain/aiperm`) holds the pairs. Every name that comes in (a request body, a filter, an API key's scopes, a licence, a database row, a token) is turned into the current name before any check: privileged, only for a person, carried to an AI application, contained in what the caller holds.
- **R2.** Both names give the same answer at every place that takes a permission. A list with both names of one permission counts it once.
- **R3.** In this release the database keeps the old names. Every query that compares a permission name with a stored one asks for both, so rows that already hold the new name are read too.
- **R4.** Taking a permission away takes both names away.
- **R5.** The permission catalogue and refusals name only the current names.
- **R6.** In this release, the list of the caller's own permissions holds both names of each pair, so a browser tab that was opened before the upgrade keeps its buttons.
- **R7.** An AI agent account is refused every permission that starts with `ai:`, except `ai:runs:read`, besides what it was refused before. A permission for AI added later is refused until somebody decides otherwise.
- **R8.** A search of the audit log for either name finds the entries written under both, in the words a person reads in the entry (message and resource name).
- **R9.** The built-in roles hold what they held. Role templates keep their version and no role made from one is shown as changed because of the names.
- **R10.** The old names appear nowhere in the server outside the pairs package and the migrations written before the change.
- **R11.** The names and descriptions people read for the nine permissions follow the new wording.

## Acceptance scenarios

1. **The same answer under both names** (R1, R2)
   - Given a caller who holds a permission
   - When they create a role or an API key naming it by its old name, its new name, or both
   - Then the result is the same, and a permission that is privileged or only for a person is refused the same way
2. **Taking away** (R4)
   - Given a role whose rows hold both names of one permission
   - When it is saved without that permission
   - Then neither name is left and the next request is refused
3. **An old browser tab** (R6)
   - Given a tab loaded before the upgrade that compares old names
   - When it reads its permissions
   - Then it finds the old names, and saving a role with them works
4. **An AI agent account** (R7)
   - Given an AI agent account with a role that holds `ai:work:assign`
   - When it asks for something that needs it
   - Then it is refused

## Permissions and isolation

- Who may do what is unchanged. AI agent accounts never held the two permissions that give work to AI; R7 now refuses them by rule too.
- While old and new versions run side by side during an upgrade, or with a new web console in front of an old server, some AI buttons and saves can be refused for a short time; nothing extra is allowed. Upgrade the server before the web console.
- Data scope: unchanged.
- Another organization: unchanged. A role of another organization stays unreadable and unchangeable under either name.
- What could be abused: sending an old name to get past a check written for the new one. R1 closes it; the tests send both names to each door.
- Audit: no new events. Old entries are not rewritten.

## Data

- Migration: changes the name and description of nine rows of `permissions`. No permission id changes. Down puts the earlier wording back.
- Existing data: unchanged. Going back to the previous release needs no step. Converting stored names to the new ones is a later release and a change of its own.
- Size: nine rows.

## Interface

- The API takes both names and answers with the new ones (R6 for the caller's own list).
- The web console of the same release uses the new names; its role search still finds a permission by the earlier name.

## Out of scope

- Converting stored rows to the new names.
- A permission to see other people's AI work.
- MCP scopes, the module id, audit event names, API paths and table names.

## Tests

| Requirement | Test |
|---|---|
| R1, R2 | `pkg/domain/aiperm`; `tests/unit`: `TestRenamedAI_SameAnswerEverywhere`, `_NeitherNameEscalates`, `_Token`, `_APIKey`; `internal/infra/postgres`: `_APIKeyRows_DB` |
| R2, R9 | `tests/unit`: `TestRenamedAI_RightsUnchanged`, `_BuiltInRolesAndTemplates` |
| R3 | `internal/infra/postgres`: `TestRenamedAI_Repository_DB`, `_ConvertedData_DB`, `_SQLNamesBothSpellings_DB`, `_TenantIsolation_DB` |
| R4 | `TestRenamedAI_RevokeRemovesBothSpellings` |
| R5 | `internal/infra/postgres`: `TestRenamedAI_Catalog_DB` |
| R6 | `tests/unit`: `TestRenamedAI_MyPermissionsListsBoth` |
| R7 | `tests/unit`: `TestRenamedAI_AgentDeniesPrefix` |
| R8 | `internal/infra/postgres`: `TestRenamedAI_AuditSearch_DB` |
| R10 | `tools/lint/aipermnames` |
| R11 | `internal/infra/postgres`: `TestRenamedAI_Wording_DB` |
