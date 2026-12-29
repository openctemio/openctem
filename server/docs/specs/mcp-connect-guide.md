# Steps where they are needed, for connecting an AI over MCP

- Status: Building
- Design: [mcp-authorization.md](../architecture/mcp-authorization.md)

## Problem

A person who installs an AI agent in their own network cannot connect it from what the page says: the address, the registration, the return address, the way back of the sign-in and the reason for "0 assets" are all missing at the place where they are needed.

## What the server does (read in the code, the text follows it)

| Fact | Where |
|---|---|
| The address is `/api/v1/mcp`. `POST /mcp` answers 404 and names it; a POST to any page address is 403 `CSRF_INVALID`, "Cross-origin request refused". | `web/src/proxy.ts`, `web/src/lib/middleware/mcp-address.ts`, `web/src/lib/server-auth-cookies.ts` |
| Return addresses: https on any host, IP address included; http only on a loopback host. On loopback the port may differ; host spelling, path and query must be equal, so `127.0.0.1` and `localhost` are two addresses. At most 20. | `server/pkg/domain/mcpoauth/redirect.go` |
| A registered application can be deleted, not changed. | `routes/mcp_oauth.go`, `registerMCPClientRoutes` |
| The consent page is open for 10 minutes, a sign-in code works once, for 60 seconds. | `mcpoauth/model.go` |
| A terminal code works with a registered client id, never with all organization data. | `app/mcpoauth/device.go` |
| All organization data: only for a role with full data, at most 7 days, ends after 24 hours without use. Otherwise a connection and a key see the assets of the person's teams and those they own, administrators too. | `model.go`, `data_scope_repository.go` |
| Only owners and administrators with `settings:write` register. | `registerMCPClientRoutes` |
| The connection list holds active connections only; ended ones are not in it, and no asset count is. | `postgres/mcp_oauth_connections.go` |

## Requirements

**Connect**
- R1 The page first asks "What do you want to connect?": a known application, your own AI agent, a job without a person. Nothing else shows until one is chosen. "Generate key" moves from the page header into the third way.
- R2 Each way is 3 to 5 numbered steps, one open at a time. The first open step is the first one the server does not know as done. A tick shows only what the server knows (registered, assets above 0, key made, connection seen), never a guess. The steps are the shared `GuidedStep`, extended with folding.
- R3 Values are real and have a copy button right behind them: address, return addresses, client id once known.
- R4 Own AI agent: register, settings, data, sign in, check. Sign in asks where the AI agent runs; for another machine it offers SSH, pasting the address back (within 1 minute), an https address, a code.
- R5 Who may not register sees whom to ask and a message to copy. Who may not make keys sees whom to ask.
- R6 The "not tried" note stays on every way or application we have not run to the end.

**Applications**
- R7 Register offers "It runs on a computer" (fills in both loopback addresses, path editable) and "It has an https address".
- R8 A refused address is explained at the field while typing, with the server's own rule. The server still decides.
- R9 After registering, the same dialog shows the client id large, with copy, and what next, with a button to step 2.

**Generate key**
- R10 Both purposes are shown in full, nothing is cut off.
- R11 With 0 assets the dialog says why before the key is made. An administrator gets "Sign in with the browser" and "Join a team"; a role without full data only the team, because a browser sign-in would see 0 as well.

**Consent page**
- R12 When all organization data may be allowed and is not ticked, one sentence says how many assets the application will see of how many. Nobody else sees it.

**Connections**
- R13 Each connection shows what it reads: the number of assets, or all organization data until its end date. At 0 a line says why, with "Join a team", or for another person's connection "Add {name} to a team".
- R14 Ended connections of the last 30 days are listed folded, with the reason, and "Connect again" for the person's own.

**Policy**
- R15 Each switch has one line on what stops working when it is off. Today that is missing for API keys and for each thing an assistant may read.

**When it fails**
- R16 One list by the message people see, with the fix: 404 or 403 for a wrong address, "Cannot connect the application", `invalid_grant`, expired page, 401, 0 assets, missing tools. The connection test opens the matching entry when a check fails.

**Docs**
- R17 The same steps in the user guide, in English. A test keeps addresses, ports and lifetimes in page, docs and server equal.

## Small server additions

| | Change | Rights |
|---|---|---|
| S1 | `GET /api/v1/mcp-access/my-reach`: own asset count and whether the own role has full data | every member, own figures only, API keys refused |
| S2 | `GET /mcp-access/status` also says whether keys and codes are allowed and DPoP is required, so that no step is shown that the policy refuses | every member, on or off only |
| S3 | Consent answer: `visible_assets`, `total_assets`, only when `full_data_available` | the person who claimed the request |
| S4 | Connection lists: `visible_assets` (one query for the whole list) and `?ended=true` with the reason | as today: own, or owners and administrators |

No new table. No change to who may register, sign in or read.

## Threats

- **A guide that talks people into too much.** The team comes first; all organization data is the second way, with its limits. Unverified applications are never suggested as a fix.
- **Sign-in code in someone else's hands.** http on a network address stays refused, also in the form. Pasting says "into the agent" and never "send it to someone". PKCE and single use are unchanged.
- **Key in a file or prompt.** The commands use a variable, never the key.
- **Figures of others.** S1 and S3 count only for the caller in the session's organization; S4 keeps the gates of the lists. Tests: another organization's id answers as today, a member never gets the total.
- **Text from outside.** Application names and addresses are shown as text; the message to copy holds only what the person typed.

## Scenarios (each becomes a test)

1. Member, own AI agent: sees whom to ask and the message with both addresses, no form, no request to the clients route.
2. Administrator registers with "It runs on a computer": both loopback addresses are sent; the dialog shows the client id; step 1 is ticked, step 2 holds the id.
3. `http://192.0.2.10/callback` typed: the sentence stands at the field and Register is off. `https://192.0.2.10/callback` is accepted by form and server.
4. Every address the form accepts passes `ValidateRedirectURI`, and every one it refuses fails (one shared table of cases).
5. Administrator in no team, Generate key: 0 assets, both ways out, "Generate anyway". Same with a member: only the team.
6. Pentest key: no asset sentence.
7. Consent, full data possible and not ticked: "128 of 2,400 assets". Ticked, or not possible: no sentence and no figure in the answer.
8. Keys or codes off in the policy: the job way and "Enter a code" say so instead of offering steps.
9. Connection of a person in no team: 0 assets with the reason; after joining a team the number changes without a new sign-in.
10. A disconnected connection stands under ended with "Disconnected by an administrator".
11. A failed check opens its entry of the list; a wrong address leads to the entry with the address.
12. Phone at 390: no sideways scrolling, one step open, all values can be copied.

## Order

1. Connect, Register, Generate key, the list, with S1 and S2, and the docs (R1 to R11, R16, R17). 2. Consent and Connections with S3 and S4 (R12 to R14). 3. Policy lines (R15).

## Tests

| Requirement | Test |
|---|---|
| R1 to R7, R9 to R11, R16; scenarios 1, 2, 5, 6, 8, 11 | `web/src/features/mcp-oauth/__tests__/connect-ways.test.tsx` |
| R2 | `web/src/features/shared/components/__tests__/guided-step.test.tsx` |
| R8, R17; scenarios 3, 4 | `return-address.test.ts` and `redirect_test.go`, one table of cases |
| S1, S2 | `mcp_my_reach_db_test.go`, `mcp_settings_device_test.go` |
