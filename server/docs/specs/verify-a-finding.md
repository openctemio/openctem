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
- **R3.** `get_finding` names the target in `target`: the web address the finding was seen at, else the asset with its port. `check_scope` answers for that target, and refuses whatever the scope check of a scan refuses. The [target field](#the-target-field) has the rules.
- **R4.** The answer "real" is a comment. It is written once, after the person confirmed that exact text. The status does not change.
- **R5.** The answer "not real" is one pending request in the person's name that names the agent. The person cannot approve it.
- **R6.** When a request is pending, or the finding is a pentest finding, a request is refused with the reason. A comment is still possible.
- **R7.** Text of the finding comes under `untrusted_data` with a notice, never beside it.
- **R8.** After the person disconnects the agent, its next call and its next token renewal fail. The person's own session goes on.

## The target field

`display_title` ("title on target") cannot be taken apart safely: a title may hold " on " and either part may be cut. `get_finding`
sends the target on its own, under `untrusted_data`, to whoever gets `display_title`. Lists do not.

| Finding | `target` | `target_protocol` |
|---|---|---|
| Seen at a web address | the address, whole or without its values (below) | its scheme |
| On a host with a port, and the scanner named the protocol | `host:port`, `[address]:port` for IPv6 | that name, for example `ssh` |
| On a host with a port, protocol not named | `host:port` | `unknown`; the port number is never read as a protocol |
| On a host without a port | the host | `unknown`, or the name the scanner gave |
| In code: static analysis, dependencies, secrets, infrastructure as code, an image, a line of a file, or any finding on a repository | absent | absent |
| On something that is no single place on the network (a range, a cloud account, a person's account) | absent | absent |
| Longer than 250 characters | absent, never cut | absent |

Secrets are masked as in `display_title`. A target with a masked part is not the whole address, and the agent asks the person.

An address in an answer to an AI application follows the same rule everywhere: in `target`, `display_title` and `title`, of one
finding, a list, an asset and the person's work. User and password (`name:password@`) are never there. Query values and the
fragment are there only when the application may read the details of the finding
([details and evidence](mcp-finding-details.md) R5 to R9); the names of the query stay. `target_incomplete` is true when
something was left out: a target without its values is not the whole address, and the agent asks the person for it instead of
testing another one. The place in `location` never has the values.

The pentest tools and prompts are apart: they send the title of a finding as it is stored, only to people of that campaign, whom the same
tools send its description. Secrets are masked there too.

## Acceptance scenarios

1. **No right** (R2): given a finding outside the person's assets, of another organization, or of a pentest they are not in, then each answers as an unknown id does, and nothing is written.
2. **Target and scope** (R3): given a finding seen at an address in scope, then `target` is that address with its scheme, and the scope answer is `allowed`; for an address without a scope entry it is `refused`.
3. **Real** (R4): when the person refuses, nothing is written; when they confirm, there is one comment and the status is as before; the same confirmation does not work twice.
4. **Not real** (R5): then one request is pending, the person's approval answers 403, and the finding is unchanged.
5. **Already asked** (R6): then `conflict`, still one request, and a comment works.
6. **Pentest finding** (R6): then the answer says it is reviewed in its campaign, and a comment works.
7. **An order in the title** (R7): then it is only under `untrusted_data`, and the finding is unchanged.
8. **Disconnected** (R8): then 401 for the call and `invalid_grant` for the renewal.

9. **Host and port** (R3): given port 8443 and no protocol, then `target_protocol` is `unknown`; given `ssh`, then `ssh`.
10. **No target** (R3): given a finding in code, a range, or an address of 251 characters, then neither field is there.
11. **A secret in the address** (R3): then it is masked in `target` as it is in `display_title`.

12. **An address with a login and values** (R3): given `https://name:password@shop.example.com/cart?view=1#top`, then without the right to details every answer has `https://shop.example.com/cart?view=` and `target_incomplete`; with it `https://shop.example.com/cart?view=1#top`, also `target_incomplete`; name and password are in no answer.

## Permissions and isolation

- The agent needs `findings:read`, `scope:read`, `findings:comment` and `findings:request` or `findings:write`, each held by the person now and allowed on the consent page. Remediator and Remediation lead do not hold `scope:read`: they can read findings and comment, `check_scope` is not offered, and the agent does not test for them. No role gets a new right.
- What could be abused: text in a finding steers the agent. It can then propose or comment, not decide: a person confirms the comment and another person decides the request.
- `check_scope` answers. It is stricter than a scan in one case: a target that no scope entry covers and nothing forbids is `refused` with `not_decided`, although a scan from the organization's own sensor may test it. The platform cannot stop an agent that runs elsewhere from sending requests: the agent must obey the answer.

## Out of scope

Evidence files, many findings at once, retests, orders sent by the platform.

## Tests

| Scenarios | Test |
|---|---|
| 1 to 8, over HTTP with a plain OAuth client | `internal/server`: `TestVerifyAFindingWithAnApplication` |
| 12, every tool | `internal/server`: `TestMCP_AnAddressFollowsTheSwitchInEveryAnswer`; `internal/infra/http/handler`: `TestMCP_AddressOfAFinding` |
| 9 to 11, each kind of target | `internal/infra/http/handler`: `TestMCP_FindingTarget` |
| Scope decisions one by one | `internal/infra/http/handler`: `TestCheckScope_*`; `internal/server`: `TestCheckScopeAnswersLikeTheScanGate` |
| Same request as in the console, each role; two people | `internal/server`: `TestMCP_RequestThroughAnApplicationEqualsTheWeb`, `TestMCP_RequestKeepsTwoPeopleAndDataScope` |
| Confirmation expires, belongs to its person, is for those arguments | `internal/app/mcpoauth`: `TestConfirmationFlow`; `internal/infra/http/handler`: `TestWriteToolArgumentsCannotDivergeFromConfirmation` |
| Hidden characters and secrets in text | `internal/infra/http/handler`: `TestGuardUntrusted_CleansRedactsAndCaps`, `TestMCP_EveryToolResultIsGuarded` |
