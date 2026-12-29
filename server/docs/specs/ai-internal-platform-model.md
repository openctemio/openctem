# The platform's model marked as internal

- Status: Agreed
- Design: [ai-context-masking.md](../architecture/ai-context-masking.md)
- Builds on: [ai-masking-per-connection.md](ai-masking-per-connection.md)

## Problem

An organization can send real data only to an address it entered itself, and
such an address must be public. A model inside the company's own network is
reachable only through the platform's provider, and that one always gets
placeholders. Solved when a platform administrator can say that the platform's
model is internal, and each organization can then decide to send it real data.

## Requirements

- **R1.** A platform administrator can mark the platform's model as internal, only
  when it is an OpenAI-compatible server whose address was entered in the
  console. A named hosted provider, and a provider set by the server
  environment, can never be marked.
- **R2.** Marking needs a super admin, a fresh confirmation, a reason, the box
  "This model runs inside our network and passes nothing on", and the name of who runs
  it, which organizations see. Nothing is inferred from the address.
- **R3.** The mark alone sends nothing. Every organization stays masked until its
  own owner or administrator turns real data on, with the same step-up, the same two
  choices (real data, then secret values) and the same audit and notice as for its
  own model.
- **R4.** The mark belongs to one address. Saving another provider or address,
  or removing the mark, ends it and every organization's choice with it, at once.
  Marking again, also the same address, starts with every organization masked.
  Naming somebody else who runs it is marking again. Another model ends it too
  ([ai-api-standards.md](ai-api-standards.md), R17). A new key, or turning platform
  AI off and on, does not.
- **R5.** A request with real data reaches only the address whose mark was checked
  for that request. When the address or the mark changed in between, the request
  is not sent. The assistant and Explain check again before every call to
  the model; an answer that is being written ends. A redirect of that server
  is never followed, to whatever host.
- **R6.** Organizations see who runs the model and never its address. The
  console says how many organizations the installation has, because each of them
  can then choose to send its data there.
- **R7.** A mark or a choice that cannot be read means masked. AI workers stay
  masked. The assistant never sends a secret.
- **R8.** Marking and removing are critical audit rows and are told to every
  administrator, with the reason and the host of the address, never its path (it
  can hold a credential). An organization whose choice
  ended this way reads it in its own setting: "Real data is off: the platform's
  model changed on {date}." It is shown from the stored choice, which no longer names the
  current mark, so no organization is written to. Its own audit log keeps when
  the choice was made and by whom.
- **R9.** Restricted data (code and evidence) may be chosen for the platform's
  model only while the mark is in force, for the assistant, AI triage and the AI
  agents alike. The choice names the mark and ends with it, like the one for
  real data. A choice from before this rule is kept, with a reminder in the
  setting, until the platform's provider, address or model changes.

## Acceptance scenarios

1. **Marked, nobody chose** (R3). Then every organization's prompt is masked.
2. **One organization turns it on** (R3). Then its prompt holds the real host
   name, and another organization's prompt stays masked.
3. **Hosted or environment provider** (R1). Marking is refused; nothing is stored.
4. **Box, name or reason missing** (R2). Refused.
5. **Not a super admin, or no fresh confirmation** (R2). Refused.
6. **Address changed** (R4). Every organization is masked at the next request;
   entering the old address and marking it again does not bring a choice back.
7. **Key or model changed** (R4). After another key the choices stay; after another
   model every organization is masked.
8. **Address changed while a request runs** (R5). The request is not sent.
9. **Stale confirmation** (R3, R4). An organization confirms for a mark that has
   ended: 409, nothing stored.
10. **Organization switches to its own provider and back** (R3). Its choice has ended.
11. **Not marked** (R3). An organization that asks for real data is refused.
12. **What an organization is told** (R6). No answer, audit row or error of an
    organization holds the platform's address.
13. **What the setting says afterwards** (R8). Given an organization's choice ended
    because the address changed, then its setting says so and since when, without the
    address; an organization that never chose sees nothing about it.
14. **Ended during an answer** (R5). Given an assistant answer that makes a second
    call, when the mark ends after the first, then the second call is not made and
    the answer ends.
15. **Unreadable setting** (R7). Nothing real is sent.

## Permissions and isolation

- Mark: super admin in the console. Choice: `settings:write` and owner or
  administrator, for the organization of the session.
- What could be abused: an administrator marks a model and then points the
  address elsewhere. R4 ends every choice in the same save, a new destination
  already needs a second super admin, and R5 covers requests on their way.
- One organization's choice never counts for another.

## Data

- Migration: none. The mark is stored with the platform provider
  (`platform_settings`, key `ai.platform`): its own random id, who runs the
  model, the person and the time; and when the last mark ended. An organization's choice is stored next to the one for its
  own provider (`masking.connections.platform`) with the id of the mark. A choice
  counts only while its id is the current one, so ending a mark needs no write
  in any organization.
- Existing data: unchanged; nothing is marked. An older version ignores both and masks.

## Interface

- Console, System > AI provider, shown only where R1 allows it: "This model runs
  inside our network" and "Who runs it". Below: "{n} organizations can then choose to send
  it real data. Each decides for itself."
- `PUT` and `DELETE /api/v1/admin/settings/ai/internal`.
- Settings > AI > Data masking: the same switches as today, with "The platform's
  model, run by {name}" in place of the address. The request names the id of the mark.

## Out of scope

- Detecting where a model really runs, or a name that later points elsewhere.
- Private addresses for an organization's own provider.
- A notification to organizations when a mark ends; the setting shows it (R8).

## Open questions

None. Decided: marking needs no second super admin, because it sends nothing by
itself and a new destination already needs one; secret values may go to the platform's
model as the same second choice, off by default; a public address may be
marked with the confirmation of R2.

## Tests

| Requirement | Test |
|---|---|
| R1, R2 | `internal/app/platformai`: `TestMarkInternal_Refusals`; `TestAIInternalModel_ConsoleRoutes_DB` |
| R3, R4, R6, R8 | `internal/infra/http/routes`: `TestAIInternalModel_OrganizationsChoose_DB` (two organizations) |
| R4 | `TestMarkInternal_EndsWithTheAddress`, `TestMarkInternal_OffOnRemoveAndAudit`, `TestAIMaskingPolicy_InternalPlatformModel` |
| R5 | `TestInternalPlatform_OnlyForTheMarkInForce`; `internal/infra/llm`: `TestInternalModel_CheckedBeforeEveryCall`, `TestFactory_InternalModelChangedWhileARequestRuns`, `TestRealDataNeverFollowsARedirect`; `internal/app/aitriage`: `TestAITriage_ModelChangedIsTriedAgain` |
| R5, scenario 14 | the assistant and Explain, each with its own test, whichever lands second |
| R7 | `internal/app/tenantai`: `TestWithInternalModel_UnreadableMeansMasked` |
| R8 | `TestMarkInternal_OffOnRemoveAndAudit` |
| R9 | `pkg/domain/tenant`: `TestTopLevel_CountsForTheConnectionItWasChosenFor`; `internal/app/tenantai`: `TestTopLevel_*`; `internal/infra/postgres`: `TestTenantAITopLevel_*`; `internal/infra/http/routes`: `TestAIUseCase_RestrictedOnlyWhereItWasChosen_DB` |
