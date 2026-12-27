# Facts missing in get_finding and get_asset

- **Status:** Draft
- **Related:** [mcp-connected-work.md](mcp-connected-work.md), [mcp-server.md](../architecture/mcp-server.md), [RFC-062](../rfcs/RFC-062-mcp-authorization.md)

## Problem

A connected AI application cannot say why a finding was closed, when a scanner last saw it, what runs on its asset or which team
owns it. The person sees all of this on the pages of the finding and the asset. Nobody left these out for protection. They were
not built yet.

## Requirements

- **R1.** `get_finding` also returns the closing reason (its code) and when it was closed, when it was last seen and by which scanner,
  its CWE ids and its CVSS score and vector. A fact that is not known is absent, never empty or zero.
- **R2.** `get_asset` has two more sections: `technologies` (name, version, category) and `owners`.
- **R3.** `owners` says whether the asset has a primary owner, how many people own it, and the names of owning teams. It never holds
  the name, e-mail address or id of a person. For an outside application the `overview` has no owner reference.
- **R3a.** The same holds for every other section and for `explain_finding_priority` and the `priority` part. For an outside
  application or key: in `changes`, a change of the owner reference stays, with its time, reason and source, and says
  `values_withheld` in place of the old and the new value; a change made by a person says `manual` without a name or id. The
  properties of the asset that name an owner or a contact are left out. For a priority
  set by hand the answer says that it was and when, and has only the computed reason.
  The console, the REST API and the built-in assistant do not go through this rule.
- **R4.** Both sections need `assets:read`, as on the page. A section that cannot be read says so and does not read as empty.
- **R5.** The asset is read first as the caller. One outside their scope is `not_found`, and no section is read for it.
- **R6.** A section holds at most 50 rows, with the total and a mark when it was cut.
- **R7.** Names that people or scanners wrote stand under `untrusted_data` and are cleaned as in every other answer.

### What stays out, and why

| Left out | Reason |
|---|---|
| Description, place, lines of code, evidence | Text and proof from tested systems. They come only when the organization and the person allow it ([mcp-finding-details.md](mcp-finding-details.md)) |
| Comments, history, the words of a closing note | Words of people, the same reason; they come under the rules of [details of a finding](mcp-finding-details.md) |
| Names of people | The same reason; the console shows them |
| Names of the controls that protect an asset | They have a right of their own, which no connection carries. The `priority` part of a finding already says that a control lowers it |

- **R8.** That reason holds for outside applications. An agent inside the platform sends to the model connection the organization
  approved, with its masking. Which of the two is asking is known from the credential of the request, set when it is
  authenticated (`middleware.IsDelegatedCredential`, `sessionCaller`). A tool argument, a header or the name of a client never
  decides it.

## Acceptance scenarios

1. **Closed finding** (R1): given a finding closed as a false positive, then the answer has its reason code and time, and not the words of the note.
2. **Unknown** (R1): given a finding without CVSS, CWE or scanner, then these fields are absent.
3. **Asset** (R2, R3): given technologies, a primary owner and an owning team, then each section has them, and the person's name,
   address and id are nowhere in the answer.
   The same is true of the whole answer with all sections when a source changed the owner reference twice and a person once, for
   a connection and for a key, and all three changes are listed.
4. **A section fails** (R4): given that technologies cannot be read, then that section says so and the rest comes.
5. **Not theirs** (R5): given an asset out of scope or of another organization, then the answer is the one for a missing asset.
6. **Many** (R6): given 400 technologies, then 50 rows, the total 400 and the mark.
7. **Text** (R7): given a technology name with hidden characters and an order to the AI, then it is cleaned and under `untrusted_data`.
8. **Who is asking** (R8): given a connection that calls itself the platform's own assistant, then it is treated as an outside application.

## Permissions and isolation

No new permission and no new scope. Every query has the organization of the request. The new sections are read only after the asset
was read with the caller's data scope.

## Data

None.

## Out of scope

- An asset that is itself an account keeps its name and `email`: they are what the asset is, not who owns it. A name somebody
  typed into a description or a tag is not searched for.
- Description, place and evidence for outside applications: [mcp-finding-details.md](mcp-finding-details.md).
- Changing an asset or an owner.
