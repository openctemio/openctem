# Connecting an AI application to an installation inside a network

- Status: Agreed; the first two pull requests (R1 to R15, R17, R20 to R22) and R23 to R28 are built
- Design: [mcp-authorization.md](../architecture/mcp-authorization.md), [RFC-062](../rfcs/RFC-062-mcp-authorization.md) §5

Read against v0.38.0.

## Problem

An installation has only an internal address and often no way out to the internet. A person starts an AI application on
their own computer, in the same network, and signs in. The application names itself by the address of a document its
publisher keeps on the internet. The server tries to read that document, cannot, and answers "Cannot connect the
application". Nothing on the page says that the network is the reason, which applications can work at all, or what to do
about the installation's own certificate.

Solved when a person in such a network connects a well-known application with the same steps as everybody else, no
outbound request succeeds during the whole sign-in, and an application that can never work there is named as such before
anybody tries.

## What the server does today

| Fact | Where |
|---|---|
| The address may be internal. It must be https; http only on a loopback host. Without that there is no sign-in at all, only keys | `server/pkg/domain/mcpoauth/endpoints.go:42-63`, `server/internal/server/mcp_oauth.go:26-41` |
| The application's document is read by the server at each new sign-in, public addresses only, 5 seconds, no redirect | `server/internal/app/mcpoauth/cimd.go:80-120` |
| A copy is kept 5 minutes to 24 hours. When it is older and the read fails, the sign-in fails, also for an application the person used yesterday | `cimd.go:279-291` |
| Before the read, the server looks the name up itself. Where only the outbound proxy can look up public names, the document is never asked for, although the proxy could reach it | `cimd.go:112-120` |
| Existing connections keep working and renewing without the document | `private_document_db_test.go:50-57` |
| An application an administrator registered, and the terminal code, need no document | `cimd.go:273-278`, `device.go` |
| The Connect tab shows the address of the browser's address bar, the sign-in accepts only the installation's public address | `web/src/features/mcp-oauth/components/connect-panel.tsx:74-78`, `service.go:311-321` |
| The certificate authority of the installation can be downloaded, but only the sensor pages offer it | `server/internal/infra/http/handler/platform_ca_handler.go:46`, `web/src/features/sensors/components/platform-ca-panel.tsx:45` |

## Requirements

**Known applications**

- **R1.** A release carries copies of the documents of the well-known applications the Connect tab offers, for those that
  publish one. Each copy is the exact published document with its address and the day it was compared.
- **R2.** The published document is asked for first and wins when it can be read. A copy is used only when it cannot be
  read. Order: the published document, the copy stored when it was last read (at most 90 days old), the shipped copy.
  Of a stored and a shipped copy, the one compared more recently is used.
- **R3.** "Cannot be read" means: no address found, no connection, a time-out, an invalid certificate, an answer 401, 403,
  407, 408, 429 or 5xx, a redirect, or an answer that is not a JSON object (the page of a blocking proxy, of any size).
  An answer 404 or 410, any other status, or a JSON object that fails today's checks, is a final no: no copy is used.
- **R4.** A name that leads to a private or other special address is never connected to, as today. The shipped copy may
  then be used, because nothing is fetched. A stored copy may not.
- **R5.** After a failed read, the server does not ask the same address again for 5 minutes when it has a copy. A person
  waits at most 2 seconds for the read when a copy exists, 5 seconds as today when none exists.
- **R6.** Every other check stays: the return address must be in the document used, the name rule, the organization's
  approval of the publisher, the blocked mark, the policy. A shipped copy approves nothing.
- **R7.** The consent page says when a copy was used: "This server could not read the publisher's page. It used the
  description from {date}." The audit entry of the approval records `document`: `published`, `stored` or `shipped`.
- **R8.** A copy used this way never replaces a document that was read later than the copy. When such a later document no
  longer lists the return address of the request, the approval is refused. A shipped copy that was approved is kept as
  never read, so it does not count as a stored copy later.
- **R20.** The guarded client alone decides whether a name may be reached; there is no look-up before it. Behind an
  outbound proxy, a name this server cannot look up goes to the proxy only when it is a known sign-in service or on the
  administrator's list of names the proxy may look up. The hosts of the shipped copies are known sign-in services. A
  name with a private or special answer, a special name (`localhost`, a metadata service) and an unknown name that cannot
  be looked up never reach the proxy.

**The Connect tab**

- **R9.** The address shown and in every command is the installation's public address, not that of the address bar. When
  they differ, one line under the address says so: "You opened this page as {a}. Applications must use the address
  above." No command shows before the address is known.
- **R10.** Each application says where it calls from: "Runs on your computer" or "Calls from the internet". For the second
  kind, one line under the group says "Cannot reach this internal address." when the address is plainly internal, or "Works
  only on port 443." when only its port differs. Chosen, it says: "This application cannot reach {address}", why, and to
  choose an application that runs on your computer. The steps stay, folded. An address that may be reachable, but with an own
  certificate authority, gets only the line "Needs a certificate that browsers trust everywhere." The custom connectors of claude.ai, Claude Desktop, Cowork and
  the Claude mobile apps are of this kind; Claude Code on a computer is of the first.
- **R11.** Plainly internal means: a private, link-local or loopback address, a name without a dot, or a name that ends in
  `.local`, `.internal`, `.lan`, `.home.arpa` or `.localdomain`. No lookup is made. In all other cases the general
  sentence of today stays.
- **R12.** When the installation has its own certificate authority, the steps begin with "Trust this installation's
  certificate": the download, the SHA-256 fingerprint, how the chosen application is told to trust it, and "Compare the
  fingerprint with your administrator". No step ever turns certificate checking off. Where the documentation of an
  application names no setting, the step names the certificates of the operating system. An application that calls from the
  internet gets no such step: trust on this computer does not help it.
- **R13.** An application that publishes no document shows the way with a registered client id, with that id filled in when
  the organization has registered it (found by the application's name), or whom to ask. It stands folded under "The
  sign-in is refused".
- **R14.** When sign-in is off because the public address is not https, the tab says that instead of steps. A person who
  may read settings also sees what to change. A job with a key stays available, because keys work without signing in.
- **R15.** **Test connection** also compares the published address with the one in use, and opens the matching entry of
  "It does not connect?". That list gains: the certificate is not trusted, the application calls from the internet, the
  description could not be read.

- **R22.** The command for Claude Code names what it asks for: `mcp:read` and `mcp:write`, whatever the person may do.
  Claude Code otherwise asks for the advertised scopes, which only read, and a tool whose scope is missing is not listed, so
  nothing would ever ask for more. The person chooses how much of it to give on the consent page, and the organization's policy
  still limits it.

**An application on another machine than the browser**

- **R23.** The Connect tab asks where the chosen application runs: this computer, or another machine. The answer changes the
  steps and is kept in the address of the page. An application that calls from the internet is not asked about. An own AI agent
  gets the same question.
- **R24.** Steps for another machine stand only for applications whose sign-in we ran there from start to end. For every
  other one the page says that it was not tried and names one that was.
- **R25.** The first step asks the installation from that machine and says what each answer means, with the way to trust the
  installation's own certificate there. A loopback address says that the other machine has to see the same address. No step
  switches a protection of the application off.
- **R26.** "It does not connect?" begins with "You pressed Allow, but the application still waits", which leads to these
  steps.

- **R27.** **Test connection** says when the person allowed an application in the last hour and its code ran out unused, unless
  the same application was connected later. Only that person is told, in the organization they allowed it for: no other
  member, no administrator, and nothing of the code.

**A person in several organizations**

- **R28.** A connection belongs to one organization, and each organization has its own address. A person in more than one
  chooses the organization above the steps; their session stays where it is. The steps, also those for another machine, give
  that organization's address and a connection name of its own, `openctem-<organization>`, so that the application keeps
  both. A person in one organization sees no such choice, the shared address and the plain name `openctem`.

**Keeping the copies true**

- **R16.** A scheduled check outside the product compares each shipped copy with the published document once a week and
  opens an issue when they differ. A release is not blocked by it.
- **R17.** The list holds at most 32 copies of at most 5 KB. A new one needs a reviewed change with the address it was
  read from.

**Documentation**

- **R21.** The how-to says for each kind of application where it calls from and what address it needs, with the source and
  the day it was read. Delivered with the first pull request.
- **R18.** The user guide has the section "Installed inside your network": which applications work, the certificate, a
  registered application, a key for jobs, and what a tunnel offered by an application's provider means (it exposes this
  address to that provider; the organization decides).
- **R19.** The operator guide lists the only paths an application needs when an operator chooses to publish the machine
  part of the address: the sign-in documents, `/oauth/token`, `/oauth/revoke`, `/oauth/device_authorization` and
  `/api/v1/mcp`. The pages for people stay internal.

## Acceptance scenarios

1. **No way out** (R1, R2): given a server whose every outbound connection fails and an organization that approved the
   publisher, when a person signs in with a known application, then the consent page appears within 3 seconds, says that
   the description from {date} was used, and the connection works and renews.
2. **Reachable** (R2): given the published document lists another return address than the copy, when the application uses
   the address only the copy has, then it is refused.
3. **Withdrawn** (R3): given the publisher answers 404 or 410, or a document with another `client_id`, then the sign-in is
   refused although a copy exists.
4. **Blocking proxy** (R3): given the network answers every address with an HTML page, with 200 or 403, then the copy is
   used.
5. **Name leads inside** (R4): given the publisher's name resolves to 10.0.0.9, then no connection is made to 10.0.0.9,
   the shipped copy is used, and for an application that has only a stored copy the sign-in is refused.
6. **Unknown application** (R6): given no copy, then the page of today appears, with the same words for every reason.
7. **Not approved** (R6): given organization A approved the publisher and organization B did not, when the same person
   signs in to B with the shipped copy, then **Allow** is off in B and **Request access** is offered; A is unchanged.
8. **Blocked** (R6): given the platform operator blocked the application, then no copy brings it back.
9. **Changed return address** (R6): given the shipped copy, when `redirect_uri` has another path, or https on another
   host, then it is refused and the browser is not sent there.
10. **Stored copy too old** (R2): given a stored copy last read 91 days ago and no shipped one, then it is refused.
11. **Older copy does not win** (R8): given a document read yesterday and a shipped copy of last month, when the read fails
    today, then yesterday's is used and stays stored.
12. **Many at once** (R5): given no way out, when 100 sign-ins start in one minute, then the publisher is asked once.
13. **Other name** (R9): given the page opened by IP address and a public address with a name, then every command holds the
    name, and the line says so.
14. **Application of the internet** (R10): given the address `https://10.0.0.5`, then the
    sentence shows, also for `https://ctem.example.com:8443`; given `https://ctem.example.com`, then the general sentence
    shows.
15. **Own authority** (R12): given an own certificate authority, a person without any right to sensors sees the download
    and the fingerprint; given a public certificate, the step is absent.
16. **Plain http** (R14): given a public address with http, a member sees "Signing in is off here. Ask an administrator",
    and no command.
17. **Only the proxy looks names up** (R20): given a server that cannot look up public names and an outbound proxy that
    can, when a person signs in with a shipped application, then the document is read through the proxy and the consent
    page speaks of no copy.
18. **The proxy is no way around** (R20): given the same proxy, when the name of an application has the answer 10.0.0.9,
    or is `localhost` or a metadata service, or cannot be looked up and is on no list, then the proxy is not asked.

## Permissions and isolation

- Who may do it: unchanged. Connecting needs a member who may use AI; approving a publisher and registering need
  `settings:write` in that organization.
- Data scope: unchanged. The connection reads what its person may read.
- Another organization: approvals, registrations and connections stay per organization. A shipped copy belongs to none and
  holds no data of any.
- Audit: `mcp_grant.authorized` gains `document`. A refusal is logged on the server with its reason, as today, and the
  page does not tell it.

| What could be abused | What stops it |
|---|---|
| A false copy gives an attacker the return address | Copies are part of the signed release, reviewed, compared weekly. There is no upload of copies, by nobody |
| Someone blocks the publisher to force an old copy | The copy holds only return addresses the publisher once named; approval and blocking still apply; 404 and 410 are final |
| The read is used to look into the network | Unchanged rule: public addresses only, checked when connecting, also before the proxy is asked. The page has the same words for every reason; the notice of R7 is shown only after sign-in |
| Another program on the computer uses the same loopback address | Unchanged: the consent page warns; PKCE; a code works once for 60 seconds |
| The person trusts a false certificate authority | The fingerprint is compared with the administrator over another way; the text says so beside the download |
| Guides that weaken the installation | No text recommends http, a disabled certificate check, unverified applications or a public address for the whole installation |

## Data

- Migration: none. The source of the document travels in the pending request that is stored as JSON today.
- Existing data: unchanged. Stored copies older than their time are now used again within R2.
- Size: at most 160 KB in the program. No new query on a hot path.

## Interface

- `GET /api/v1/mcp-access/status` gains `address`, `address_internal`, `sign_in` (`on`, `no_https_address`) and
  `private_ca` (`null` or the list of SHA-256 fingerprints of the authorities that have not expired). `address` is the origin
  only, empty when none is set; the page derives the rule about the port from it. Every member may read it; all of it is public already.
- `GET /api/v1/oauth/requests/{id}` gains `document` (`published`, `stored`, `shipped`) and `document_date`.
- No new setting. The behaviour is the same with and without internet access, so nobody has to say which one it is.

## Compatibility with v0.38.0

- Applications, connections, keys, registered applications and policies keep working unchanged.
- An older web with a newer server, or the reverse, shows the page of today.
- Going back to v0.38.0: connections made through a copy keep working; a new sign-in without a way out fails again.

## Limits, failure and recovery

- The publisher's document cannot be read and no copy exists: the page of today, and "It does not connect?" leads to
  registering the application.
- A publisher changes its return address and the installation is never updated: the sign-in is refused at the return
  address check. Recovery: update, or register the application.
- The certificate authority changes: every person downloads it again. The page shows the new fingerprint.

## Out of scope

- Applications that call from the internet to an internal address. The product opens no tunnel and no public relay.
- Reading a document from a private address. Such an application is registered.
- Uploading a copy by an administrator: a registered application does the same with less to go wrong.
- A return address with http on a network address.
- Turning dynamic registration on by default.

## Open questions

| Question | Answer |
|---|---|
| Ask the person whether the server has internet access? | No. The server finds out by itself; a question nobody can answer is a worse page |
| Deliver copies with the release feed, not the release? | No. The feed's readers refuse unknown fields, and return addresses change rarely. Reconsider if one changes twice in a year |

## Tests

| Requirement | Test |
|---|---|
| R2 to R8, scenarios 1 to 12 | `internal/app/mcpoauth/shipped_document_db_test.go`, a fetcher per kind of failure |
| R1, R17 | `internal/app/mcpoauth/shipped_documents_test.go`: every copy passes `parseClientMetadataDocument`, and its host is a known sign-in service |
| R7 | `web/src/features/mcp-oauth/__tests__/consent-view.test.tsx` |
| R20, scenarios 17 and 18 | `internal/app/mcpoauth/cimd_proxy_test.go`; that the proxy is then asked by name, `pkg/httpsec/egress_test.go` |
| R9 to R15, scenarios 13 to 16 | `web/src/features/mcp-oauth/__tests__/inside-network.test.tsx`, `mcp_settings_device_test.go`, `pkg/domain/mcpoauth/installation_test.go` |
| R23 to R26 | `web/src/features/mcp-oauth/__tests__/other-machine.test.tsx` |
| R27 | `server/internal/app/mcpoauth/unreceived_db_test.go`, `web/src/features/mcp-oauth/__tests__/connection-test.test.tsx` |
| R28 | `web/src/features/mcp-oauth/__tests__/own-address.test.tsx` |
| R22 | `web/src/features/mcp-oauth/__tests__/client-setup.test.tsx`; by hand with Claude Code 2.1.358: both given, and reading only where the organization allows no more |
| R16 | a script test (planned with pull request 3) |
| Scenario 1 by hand | Done on 29 December 2026 with Claude Code 2.1.358, `https` and an own certificate authority. Outbound traffic refused: the consent page after 0.5 s. No answer to the look-up or to the connection: 2.5 s at the first sign-in, 0.6 s at the second, with a stored and with a shipped copy. An unknown application is refused after 5 s |

## Pull requests

| # | Content | Size | Needs |
|---|---|---|---|
| 1 | Shipped copies, order of sources, time limits, audit field (R1 to R8, R17, R20 to R22) | M, about 450 lines with tests | none |
| 2 | Status fields, address, certificate, where an application calls from, test and list (R9 to R15) | M, about 500 | picture agreed |
| 3 | Weekly comparison (R16) | S, about 100 | 1 |
| 4 | User guide and operator guide (R18, R19), after the trial by hand | S | 1, 2 |

## Screens that need a picture

1. **Connect tab inside a network.** Two groups of applications: "Runs on your computer", "Calls from the internet".
   The second is grey with one sentence why. Above the steps the public address, with the line when it differs.
   Phone: the groups stand below each other, one step open.
2. **Step "Trust this installation's certificate".** Download button, fingerprint in groups of four with copy, the command
   for the chosen application. One sentence: compare it with your administrator. Absent with a public certificate.
3. **Consent page with a copy.** The page of today with one quiet line below the publisher: the description from {date} was
   used. No warning colour; nothing else moves.
