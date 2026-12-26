# Verify a finding with a connected application

- Status: Building
- Design: [MCP server](../architecture/mcp-server.md), [MCP authorization](../architecture/mcp-authorization.md)
- Guide: [Let an outside agent verify a finding](../how-to/verify-a-finding-with-an-agent.md)

## Problem

A person has an agent of their own that can test whether a finding is real. It should read that finding, learn whether it
may test the target, and bring the answer back, with no more rights than the person and without closing anything itself.
Every step exists; one test has to prove that they work together, from registering the agent to disconnecting it.

## Requirements

- **R1.** An administrator registers the agent and gets its client id. The person connects it with their own sign-in: authorization code, PKCE S256, bound to this server.
- **R2.** A finding the person may not open answers like one that does not exist, to a read, a comment and a request.
- **R3.** `get_finding` names the target in `display_title` ("title on target"): the address the finding was seen at, else the asset with its port. `check_scope` answers for that target what a scan would get.
- **R4.** The answer "real" is a comment. It is written once, after the person confirmed that exact text. The status does not change.
- **R5.** The answer "not real" is one pending request in the person's name that names the agent. The person cannot approve it.
- **R6.** When a request is pending, or the finding is a pentest finding, a request is refused with the reason. A comment is still possible.
- **R7.** Text of the finding comes under `untrusted_data` with a notice, never beside it.
- **R8.** After the person disconnects the agent, its next call and its next token renewal fail. The person's own session goes on.

## Acceptance scenarios

1. **No right** (R2): given a finding outside the person's assets, of another organization, or of a pentest they are not in, then each answers as an unknown id does, and nothing is written.
2. **Target and scope** (R3): given a finding seen at an address in scope, then the address is in the answer and the scope answer is `allowed`; for an address without a scope entry it is `refused`.
3. **Real** (R4): when the person refuses, nothing is written; when they confirm, there is one comment and the status is as before; the same confirmation does not work twice.
4. **Not real** (R5): then one request is pending, the person's approval answers 403, and the finding is unchanged.
5. **Already asked** (R6): then `conflict`, still one request, and a comment works.
6. **Pentest finding** (R6): then the answer says it is reviewed in its campaign, and a comment works.
7. **An order in the title** (R7): then it is only under `untrusted_data`, and the finding is unchanged.
8. **Disconnected** (R8): then 401 for the call and `invalid_grant` for the renewal.

## Permissions and isolation

- The agent needs `findings:read`, `scope:read`, `findings:comment` and `findings:request` or `findings:write`, each held by the person now and allowed on the consent page. Fixer and Fix lead do not hold `scope:read`: for them `check_scope` is not offered, and an agent that follows the guide does not test.
- What could be abused: text in a finding steers the agent. It can then propose or comment, not decide: a person confirms the comment and another person decides the request.
- `check_scope` advises. The platform cannot stop an agent that runs elsewhere from testing.

## Out of scope

Evidence files, many findings at once, retests, orders sent by the platform.

## Tests

| Scenarios | Test |
|---|---|
| 1 to 8, over HTTP with a plain OAuth client | `internal/server`: `TestVerifyAFindingWithAnApplication` |
| Scope decisions one by one | `internal/infra/http/handler`: `TestCheckScope_*` |
| Same request as in the console, each role; two people | `internal/server`: `TestMCP_RequestThroughAnApplicationEqualsTheWeb`, `TestMCP_RequestKeepsTwoPeopleAndDataScope` |
| Confirmation expires, belongs to its person, is for those arguments | `internal/app/mcpoauth`: `TestConfirmationFlow`; `internal/infra/http/handler`: `TestWriteToolArgumentsCannotDivergeFromConfirmation` |
| Hidden characters and secrets in text | `internal/infra/http/handler`: `TestGuardUntrusted_CleansRedactsAndCaps`, `TestMCP_EveryToolResultIsGuarded` |
