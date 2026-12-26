# Working through a connected AI application

- Status: Building
- Design: [MCP authorization](../architecture/mcp-authorization.md), [MCP server](../architecture/mcp-server.md)

## Problem

People ask an AI application they connected about their work in OpenCTEM. It should give them what the web console gives
them, no more and no less. Today a person whose role is to fix findings can ask for a decision in the console, but not
through their application. And nobody can tell which parts of the product an application can reach.

## Requirements

### Same request, same rights

- **R1.** Whoever may file a false-positive or accepted-risk request in the console (`findings:write` or
  `findings:request`) may file it through a connected application they approved for it. Nobody else may.
- **R2.** The request is the one the console files: same checks, pending, in the person's name. It also names the application.
- **R3.** It never decides itself. The person it was filed for cannot approve it, also when they are the only approver.
- **R4.** A finding the person may not open, or of another organization, answers exactly as one that does not exist.
- **R5.** An application gets only the permissions its person holds at that moment. API keys file nothing.
- **R6.** A connection without the scope is asked to get it only if the person holds one of the two permissions.

- **R6a.** The organization's channels (chat, webhook, shared mailbox) hear that such a request waits, in the platform's own words
  with a link: neither what the AI wrote nor which finding it is about. The approvers read both in the console. The same holds for
  requests of the platform's own AI. A request a person makes reads as before.

### A map that stays complete

- **R7.** Every REST route has one recorded decision: the tool that does the same, or a reason from a fixed list.
- **R8.** The build fails for a route without a decision and for a decision whose route or tool does not exist, and names the line.

## Acceptance scenarios

1. **Fixer, Fix lead, Member** (R1, R2): given a finding they may open, when they file the same request in the console and
   through an application, then both are stored alike and pending, the finding is unchanged, and the second names the application.
2. **Viewer** (R1, R6): then both are refused, nothing is stored and no wider access is offered.
3. **Hidden finding** (R4): given one of another organization, one outside the person's assets and an unknown id, then each answers `not_found`.
4. **Own request** (R3): given an owner who is the only approver, when they approve their application's request, then it is refused and stays pending.
5. **API key** (R5): then refused.
5a. **Channels** (R6a): given a request through an application, then the stored message has no word of its justification and no title of
   the finding, before and after the decision. Given the same request from the console, then the message is as before.
6. **Other statuses** (R1): when the tool is asked to start, fix or close a finding, then it refuses.
7. **New route** (R7, R8): given a route added without a line in the list, then the test fails and names the route and the file.

## Permissions and isolation

- Who may do it: `findings:write` or `findings:request`, the same pair as the REST route. A test compares the tool's
  permissions with its route's, so neither can change alone.
- Data scope and organization: the finding is read as the person before anything else happens.
- What could be abused: text in a finding could talk an application into filing a false request. It changes no finding,
  is marked as written by the application, allows one pending request for each finding, and a second person decides it.
- Audit: each call is recorded as before (`mcp.tool_called`), refused ones too.

## Data

- Migration: none. Connections that already have the scope keep it. It gives `findings:request` only to people who hold it.

## Interface

The scope `mcp:findings.propose` stands for both permissions. Its text on the consent page does not change.

## Out of scope

- Any new kind of request, and approving through an application.

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R4 | `internal/server`: `TestMCP_RequestThroughAnApplicationEqualsTheWeb` |
| R1 | `internal/infra/http/handler`: `TestMCPToolsAndPromptsMatchTheirRESTRoutes` |
| R3, R4 | `internal/server`: `TestMCP_RequestKeepsTwoPeopleAndDataScope` |
| R5 | `internal/infra/http/handler`: `TestProposeForAPersonWhoMayOnlyAskForADecision`; `pkg/domain/mcpoauth`: `TestScopesFor` |
| R6 | `internal/infra/http/handler`: `TestProposeAsksForTheScopeOfWhoeverMayRequest` |
| R7, R8 | `internal/infra/http/handler`: `TestEveryRouteHasAnAIAgentDecision`, `TestAIAgentRouteListRefusesMistakes` |
