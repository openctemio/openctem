# In-product assistant

Status: in progress. The tool layer and the permission rule below are shipped;
the conversation service, the panel and the help index are planned.

A signed-in person asks questions about their organization's data (findings,
assets, scope, campaigns, vulnerabilities, remediation, scans, sensors, their
own work) and about how to use the product. Answers are read-only and name the
records they come from.

## The permission rule

**The assistant acts with exactly the asking person's permissions, never
more.** This is a security floor, not a setting.

- Every tool call runs through the same authorization as the person's own REST
  request: the same tenant, permission, module, data scope (groups, business
  units, ownership, grants), pentest campaign membership, TLP limit and field
  masking. A value the person sees masked reaches the assistant masked.
- There is no service account, no AI agent principal and no elevated path. The
  assistant never reads with another identity, and no tool result is cached
  between calls or shared between people.
- The person's current session decides. Permissions are checked when each tool
  is called, not when the conversation starts: a permission revoked between two
  calls refuses the next one, and a revoked session ends the answer.
- The assistant uses the tenant session only. Platform console powers are never
  reachable from it, and an API key or MCP connection cannot call it.
- Read tools only. A tool that changes data or files a request is not part of
  the assistant's tool set.

Where the assistant gets less than the REST endpoint, it is deliberate and
never the other way round:

- pentest campaign data is read with campaign membership only (no
  administrator override) and within the organization's TLP limit for AI
  applications;
- every result passes the MCP result guard, which removes hidden text and
  redacts secrets.

## How it is enforced

The assistant calls the MCP tool registry through a view bound to the
person's request (`SessionTools`, `server/internal/infra/http/handler/assistant_tools.go`).

| Step | Code |
|---|---|
| Only a person's own session (no `oct_` key, no MCP connection, a user and a tenant present) | `sessionCaller` |
| Only read tools (`Write` and `Propose` tools answer as unknown) | `sessionReadTool` |
| Module gate, then the permission, at call time on the context of the call | `toolGate` (shared with MCP) |
| The executor reads with the person's data scope and the administrator bypass their REST request has; a delegated credential never gets the bypass | `callerIsAdmin` |
| Result guard and size cap | `execTool` (shared with MCP) |
| Audit of every call (`assistant.tool_called`, sanitised arguments, never results) | `SessionTools.audit` |

MCP keeps its own behaviour: an `oct_` key or MCP connection reads with the
key's scopes and never with the administrator bypass.

Tests: `assistant_tools_test.go` (session only, read tools only, permission
revoked between calls, delegated credentials never admin) and
`assistant_tools_parity_db_test.go` (same rows as REST for an administrator, a
data-scoped member and a member with no scope row; out-of-scope and
other-tenant findings answer not found; a secret never reaches the assistant in
clear).

## Planned

- Conversation service: a streamed endpoint on the tenant session, a bounded
  read-only tool loop on the organization's AI provider, answers that cite the
  records they used, per-person conversations with retention and delete.
- Data sent to a hosted model: the `assistant` AI use case with its data class
  ceiling, masking with the platform-kept map, TLP and campaign AI-off,
  secrets never sent.
- Reopening an old conversation re-checks every cited record with the person's
  current rights and blanks an answer whose records they can no longer see.
- A side panel in the web console with suggested questions per page, and
  answers about using the product from the bundled documentation.
