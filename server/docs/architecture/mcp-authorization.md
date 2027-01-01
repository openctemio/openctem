# MCP authorization (OAuth 2.1 for MCP clients)

> Shipped vs planned. Design and decisions: [RFC-062](../rfcs/RFC-062-mcp-authorization.md).
> The MCP server itself: [mcp-server.md](./mcp-server.md).

OpenCTEM is the OAuth 2.1 authorization server for its own MCP endpoint,
following the MCP authorization specification (revision 2026-07-28). An MCP
client needs only the endpoint URL, `${APP_URL}/api/v1/mcp`, to find out how
to get a token.

## Flow

```mermaid
sequenceDiagram
    autonumber
    participant AI as MCP client
    box API
    participant MCP as POST /api/v1/mcp (MCPOriginGuard, MCPChallenge, MCPCredentialAuth)
    participant AS as mcpoauth.Service (/oauth/*)
    end
    participant W as Web /oauth/consent (session, re-verification when the organization requires it)
    participant DB as Postgres mcp_oauth_* tables
    AI->>MCP: request without a token
    MCP-->>AI: 401 WWW-Authenticate Bearer resource_metadata, scope
    AI->>AS: GET /.well-known/oauth-protected-resource/api/v1/mcp, /.well-known/oauth-authorization-server
    AI->>AS: GET /oauth/authorize - client_id (metadata URL, octc_, or octd_ when DCR is on), redirect_uri exact, S256, resource = APP_URL/api/v1/mcp
    AS->>DB: request row, 10 min
    AS-->>W: 302 /oauth/consent?request=id
    W->>AS: POST /api/v1/oauth/requests/{id}/approve (requireStepUp, API keys denied)
    AS->>AS: active member, org policy (enabled, client, scopes), granted = policy scopes and held permissions
    AS->>DB: code HMAC hash, 60 s, single use, audit mcp_grant.authorized
    AS-->>AI: redirect_uri?code, state, iss
    AI->>AS: POST /oauth/token - code, code_verifier, redirect_uri, resource (DPoP proof checked first)
    AS->>DB: reused code revokes the grant, issueGrant re-checks membership and policy
    AS-->>AI: octm_at_ 10 min, octm_rt_ (rotating, 14 d idle, grant at most 90 d)
    AI->>MCP: tools/call with Bearer or DPoP access token
    MCP->>AS: AuthenticateAccessToken - grant active, resource match, DPoP rules, member, policy
    MCP-->>AI: result in untrusted_data, or 403 insufficient_scope, audit mcp.tool_called
```

## Identifiers

All derived from `APP_URL` (`mcpoauth.NewEndpoints`), which must be an `https`
origin with no path (plain `http` only on a loopback host):

| Name | Value |
|---|---|
| Issuer | `${APP_URL}` |
| Resource (RFC 8707, RFC 9728) | `${APP_URL}/api/v1/mcp` |
| Protected Resource Metadata | `${APP_URL}/.well-known/oauth-protected-resource/api/v1/mcp` (root fallback `/.well-known/oauth-protected-resource`) |

**An organization's own address** (`Endpoints.OwnAddressURL`):
`${APP_URL}/api/v1/mcp/o/<organization id>`, a second resource beside the shared
one, with its own metadata document at
`${APP_URL}/.well-known/oauth-protected-resource/api/v1/mcp/o/<organization id>`.
The id is the organization's, so renaming it changes nothing. `ParseResource`
accepts the shared address or an own address in the canonical lower-case id form
(scheme and host case-insensitive, one trailing slash ignored; no query,
fragment or other path). The issuer, the authorization server and the token
endpoint are the same for every address.

The address names the organization; it never grants anything. A request is
served only when the address, the organization of the token's grant (or of the
`oct_` key) and the grant's resource agree. A token or key of organization A at
B's address answers `401`, the same as a bad token, and an organization that
does not exist is answered like one the caller is not in.

Without a usable `APP_URL` there is no discovery: the endpoint accepts `oct_`
keys only and a refusal carries no challenge (logged at startup).

## Discovery (shipped)

- `GET /.well-known/oauth-protected-resource/api/v1/mcp` and
  `GET /.well-known/oauth-protected-resource`: the RFC 9728 document
  (`resource`, `authorization_servers`, `scopes_supported`,
  `bearer_methods_supported: ["header"]`). Public, cacheable for 5 minutes,
  readable from any origin, rate limited per IP.
- `GET /.well-known/oauth-protected-resource/api/v1/mcp/o/{id}`: the same
  document with `resource` set to that own address (RFC 9728 section 3.3: the
  `resource` equals the address the client used). It is built from the id alone,
  without reading whether the organization exists, so it tells nothing. An id
  that is not in canonical form is `404`.
- A `401` or `403 insufficient_scope` at an own address names that address's
  metadata document.
- Every `401` from `POST /api/v1/mcp` carries
  `WWW-Authenticate: Bearer resource_metadata="…", scope="…"` with the offered
  scopes (`middleware.MCPChallenge`). Other statuses never carry it.
- **Offered scopes** (`mcpoauth.OfferedScopes`, in the challenge and in
  `scopes_supported` of both documents): the read scopes and `mcp:write`.
  Applications ask for what they are offered and the consent page never grants
  more than was asked, so without `mcp:write` a connection could only read.
  It is an offer: the person's choice (below), their rights and the
  organization's policy decide, and nothing is granted before they allow it.
  A terminal sign-in that names no scope gets the read scopes only.
- The gateway sends `/.well-known/oauth-protected-resource*` to the API (plane
  `mcp`, generated `deploy/gateway/planes.caddy`); `next dev` rewrites it to
  the API, and the web proxy leaves `/.well-known/oauth-*` alone.

## Origin check (shipped)

`POST /api/v1/mcp` refuses (`403`) a request whose `Origin` header is present
and is neither the public origin nor one of `CORS_ALLOWED_ORIGINS`
(`middleware.MCPOriginGuard`; MCP Streamable HTTP requires servers to validate
`Origin` against DNS rebinding). Clients that are not browsers send no
`Origin` and are unaffected. `*` never opens the check.

The web site answers `POST /mcp`, the usual wrong address, with a fixed `404` that names
`/api/v1/mcp` (`web/src/lib/middleware/mcp-address.ts`). It reads nothing of the request and runs
before the CSRF check of pages, which stays as it is for every other request.

## Scopes (shipped catalog)

`pkg/domain/mcpoauth/scope.go` is the closed list; an unknown scope is refused.

| Scope | Permissions |
|---|---|
| `mcp:findings.read` | `findings:read` |
| `mcp:assets.read` | `assets:read` |
| `mcp:paths.read` | `attack_surface:paths:read` (the exposure chains tool); a grant made before this scope existed does not include it |
| `mcp:compliance.read` | `compliance:frameworks:read` |
| `mcp:pentest.read` | `pentest:campaigns:read`, `pentest:findings:read`, `pentest:retests:read`, `pentest:templates:read` |
| `mcp:scope.read` | `attack_surface:scope:read` |
| `mcp:tasks.read` | `findings:remediation:read` (the tasks tools); a grant made before this scope existed does not include it |
| `mcp:findings.comment` (write) | `findings:comment`; not in the default scopes: an application asks for it by name or after an `insufficient_scope` challenge. Allowed unless the organization policy narrows the scopes. A call runs at once unless the organization or the person switched asking on (below) |
| `mcp:findings.propose` (write) | `findings:write`, `findings:request`; obtained like the comment scope; its tools file requests; a connection with this scope alone decides nothing (below) |
| `mcp:work` (write) | `findings:comment`, `findings:fix_apply`, `findings:write`, `findings:request`; obtained like the comment scope; the person's everyday work, within the limits below |
| `mcp:findings.work` (write) | `findings:status`, `findings:assign`, `findings:triage`, `findings:bulk_update`, `findings:severity`, `findings:remediation:write`, `findings:verify`; obtained like the comment scope. Deleting, approving and scanning are not on it. `mcp:work` did not grow by it: a connection made before this scope existed works on findings only after its person connects it again |
| `mcp:read` | whatever the person may read, apart from administration and secrets; the list is pinned in `pkg/domain/mcpoauth/testdata/carried.txt`. Beside a narrower read scope the person may leave it out at consent (`wide_read` in the approve body, [agent-tools.md](../specs/agent-tools.md) R11a) |
| `mcp:write` (write) | whatever the person may change, apart from administration, approvals, secrets and starting the organization's own AI; same list; offered up front (see Discovery), so the person chooses it at consent. Deleting for good and widening the scan scope always ask ([ai-acts.md](../specs/ai-acts.md)). An existing connection has it only after its person allows it |
| `mcp:work.take` (write) | `ai:work:assign_own`; never granted because an application asks for it: it is on a connection while its person agrees to a kind of work ([spec](../specs/agent-work.md)) |
| `mcp:pentest.draft` (write) | `pentest:findings:write`; obtained like the comment scope; saves pentest drafts another campaign member confirms (below) |

A test fails when an MCP tool or prompt needs a permission no scope covers.

**Never over MCP.** `mcpoauth.NeverOverMCP` follows the kinds of work in `aiact`: no scope carries approvals, stored secrets and leaked passwords, administration (settings, members, teams and roles, service accounts, integrations and API keys, managing sensors, audit, scan profiles, suppressions), nor starting the organization's own AI. Three permissions of these kinds are carried for one narrower act each ([agent-tools.md](../specs/agent-tools.md), R13). `Permissions` drops a refused permission even if a scope listed it, and tests check the catalogue.

## Authorization server (shipped)

| Endpoint | What it does |
|---|---|
| `GET /.well-known/oauth-authorization-server` | RFC 8414 metadata: endpoints, `code` + S256 only, grants `authorization_code`, `refresh_token` and `urn:ietf:params:oauth:grant-type:device_code`, `device_authorization_endpoint`, `token_endpoint_auth_methods_supported: ["none"]` (public clients), `client_id_metadata_document_supported`, `authorization_response_iss_parameter_supported` |
| `GET /oauth/authorize` | Validates the request and stores it for 10 minutes, then redirects to the web page `/oauth/consent?request=<id>` |
| `POST /api/v1/oauth/requests/{id}` (`GET`), `/approve`, `/deny` | Consent API for the web page: signed-in session in its current organization, CSRF; API keys refused |
| `POST /oauth/token` | `authorization_code` (with `code_verifier`, `redirect_uri`, `client_id`, `resource`), `refresh_token`, and the device code grant (below) |
| `POST /oauth/device_authorization` | RFC 8628 device authorization (below): `client_id`, `scope`, optional `resource`; public, rate limited per IP like the token endpoint |
| `POST /api/v1/oauth/device` | The person enters a terminal's user code (signed-in session, CSRF; API keys refused); returns the request id the consent page shows |
| `POST /oauth/revoke` | RFC 7009; a token of the presenting client revokes its whole grant; always `200` |

**How much it may do.** When more than one answer is possible, the request carries `access_levels` (`all`, `findings`, `propose`,
`read`, the widest first, each with its scopes) and `access_level`, where the choice starts: the widest, or `read` for an
application that nobody vouches for. The approve body names the chosen one. Below `all` the person may give `mcp:findings.work` or
`mcp:work` in place of the `mcp:write` that was asked for, because `mcp:write` contains them. No level holds a permission that was
not asked for, or a scope the organization does not offer; a level that was not offered is refused. `read` also takes no work: neither what
was agreed before nor what is ticked beside it gives `mcp:work.take`. The earlier agreement stays stored for the application's other
connections and counts again on the next approval with a wider level; a connection allowed without work gets it only when its
person agrees to work after that.

The gateway sends these paths to the API (plane `mcp`); the consent page
`/oauth/consent` is the web app's.

### Authorization request

Checked in this order (`mcpoauth.Service.StartAuthorization`):

1. No parameter repeated. The client is resolved (below) and the
   `redirect_uri` must match one of its registered URIs exactly; a loopback
   `http` URI may differ only in port (RFC 8252 §7.3). Any failure here is an
   error page: the browser is never sent to an untrusted address. When the
   client's document could not be read the page adds, whatever the reason,
   that an application inside the network must be registered by the
   organization.
2. Then, with the error sent back to the redirect URI (with `state` and
   `iss`) when an organization registered the client or its host is on the
   platform's trusted list, and shown as the error page for any other client
   (no person has seen the request yet): `response_type=code`; `code_challenge_method=S256` and a 43
   character challenge (`plain` refused); `resource` equal to
   `${APP_URL}/api/v1/mcp` or to an organization's own address (scheme and host
   case-insensitive, trailing slash ignored; else `invalid_target`); `prompt=none` is `consent_required`;
   `offline_access` is dropped (every connection gets a refresh token); other
   unknown scopes are `invalid_scope`; no scope means the offered scopes.

### Terminal sign-in: device authorization grant (shipped)

For a client whose browser is on another machine (SSH session, container,
remote desktop), where the loopback redirect cannot reach it. RFC-062 §6a;
`mcpoauth/device.go`, `postgres/mcp_oauth_device.go`.

| Step | What happens |
|---|---|
| Ask | `POST /oauth/device_authorization` with `client_id` = `octc_terminal` (the platform's terminal client, migration `mcp_oauth_device_grant`) or an organization client. Metadata-document and dynamic clients: `unauthorized_client`. Answer: `device_code` (`octm_dc_…`), `user_code` (`XXXX-XXXX`, base-20 consonants), `verification_uri` `${APP_URL}/oauth/device`, `expires_in` 600, `interval` 5; no `verification_uri_complete`. Stored in `mcp_oauth_requests` with `flow = device`, both codes as HMAC hashes, the requester's IP (trusted-proxy aware) and user agent (printable ASCII, 256 characters) |
| Enter | Web page `/oauth/device` → `POST /api/v1/oauth/device` `{user_code}`. Normalized (case, spaces and dash ignored). The first person who enters a code owns the request; any unusable code is the same 404. Refused (403) when the session's organization has `device_flow_disabled`. Limited per address (login rate, 5 a minute) and per person (10 a minute), bucket `mcp-user-code`. A device request is never claimable by id (`ClaimRequest` only matches a code-flow request or one already bound to the caller) |
| Decide | The consent page (same API) gets `flow: "device"`, `requester_ip`, `requester_user_agent`, `requested_at`, `your_ip`, `same_address`; `verified` is false (the application's name cannot be checked), no redirect. Finding details can be allowed when the organization has them on, the person ticks them and the step-up is fresh. Approve (re-verification when the organization requires it, as always) stores no code and answers `redirect_to: ""`. Audit `mcp_grant.authorized` / `mcp_grant.denied` carry `flow`, `requester_ip`, `requester_user_agent` |
| Poll | `POST /oauth/token` `grant_type=urn:ietf:params:oauth:grant-type:device_code`, `device_code`, `client_id`, optional `resource`: `authorization_pending`, `slow_down` (interval +5 s, at most 60 s), `access_denied`, `expired_token`, or tokens (same lifetimes, DPoP as usual). Judged under a row lock; a code polled with another `client_id` is `invalid_grant` and not consumed; a redeemed code presented again revokes its grant (`mcp_grant.code_reused`, `flow: device`) |
| Use | The grant has `flow = device` (shown in connection lists as `flow`); membership, permissions and policy are re-read on every request as for any grant; `device_flow_disabled` stops it at its next request or refresh |

`resource` may name an organization's own address. The person then enters the
code in that organization: the answer to the code entry carries `org`, the page
opens it, and approval in another organization is refused as above.

A client that speaks the device grant uses `octc_terminal` as its client id.
A client that speaks only the browser flow can still sign in from a remote
terminal by forwarding its loopback callback port over SSH, or by pasting the
final redirect address back when the client offers that.

### Clients (shipped part)

- **Client ID Metadata Document**: a `client_id` that is an `https` URL with
  a path (no user info, query, fragment or dot segments). The document is
  fetched through `pkg/httpsec` (special names, and names with a private or
  special answer, refused before a connection or a proxy is asked), without
  following redirects, 5 KB
  and 5 seconds at most, cached for `max-age` bounded to 5 minutes..24 hours
  (default 1 hour), errors never cached. It must repeat the URL as
  `client_id`, name the client, list 1..20 redirect URIs (`https`, or `http`
  on loopback) and be a public client (no secret, `token_endpoint_auth_method`
  absent or `none`). The name is cleaned of control and bidirectional
  characters. The stored copy is in `mcp_oauth_clients`. A fetched document is stored there only when a signed-in person approves the consent (migration `mcp_oauth_pending_client`); until then it is kept on the authorization request (`pending_client`).
- **A publisher this server cannot read** ([spec](../specs/mcp-inside-a-network.md)):
  an installation inside a network connects well-known applications with a copy
  of their document. The published document always comes first. Only when nothing
  of the publisher comes through (no address, no connection, a time-out, a
  certificate that does not verify, 401, 403, 407, 408, 429, 5xx, a redirect, a
  page that is not a JSON object) the more recent of two copies serves: the
  stored one, at most 90 days after this server read it, or the one shipped in
  `internal/app/mcpoauth/documents/`. 404, 410 and a document that fails the
  checks are final. A name that leads to a private address uses the shipped copy
  only. With a copy a person waits 2 seconds at most, and the publisher is asked
  again after 5 minutes. A copy approves nothing: the publisher's approval, the
  policy, the blocked mark and the return address are checked as always. The
  consent page names the day of the copy, the audit entry `mcp_grant.authorized`
  has `document` (`published`, `stored`, `shipped`), and a document read later is
  never replaced by a copy.
  401 and 403 count as not read because blocking proxies answer that way. So a
  publisher who withdraws a document must answer 404 or 410; otherwise the
  platform operator blocks the application here.
- **Organization clients** (`octc_…`): an owner or administrator registers
  them under Settings, Outside AI apps (MCP), Applications: a name and exact redirect URIs
  (`https`, or loopback `http` any port). `GET/POST /api/v1/mcp-access/clients`,
  `DELETE /api/v1/mcp-access/clients/{id}` (`settings:read`; changes
  `settings:write` and re-verification when the organization requires it), audited `mcp_client.registered` /
  `mcp_client.deleted`. Verified in their organization, never usable in
  another. Deleting one ends its connections.
- **Dynamic registration** (`octd_…`, RFC 7591, `POST /oauth/register`) only
  when the operator sets `MCP_OAUTH_DCR_ENABLED=true` (otherwise 404 and no
  `registration_endpoint` in the metadata). Public clients only
  (`token_endpoint_auth_method` none), grants `authorization_code` and
  `refresh_token`, response type `code`, `application_type` native or web,
  redirect URIs as above; 3 registrations a minute per address. Always
  unverified: only organizations with `any_client` can use them.
- A client with `blocked_at` set is refused everywhere, including its
  existing grants.

**Names.** An application chooses its own name, so one whose name starts with the product's name (case, spacing, full-width, look-alike and blank-looking letters ignored) is answered `unauthorized_client` when it asks for access, unless an organization registered it or its publisher is in `MCP_OAUTH_TRUSTED_CLIENT_HOSTS`. Existing connections are not checked again. A proposal stores the application's name with the host of its metadata document.

### Consent

The person opens `/oauth/consent?request=<id>` (signing in first if needed).
The first signed-in user who opens it claims it; nobody else can read or
answer it. The page works in the session's current organization and offers
the organization switcher, which applies that organization's SSO and MFA
rules. A request for an organization's own address is answered only in that
organization: the page opens it first (`?org=`), shows its name instead of the
switcher and says that the address belongs to it. In another organization,
read, approve and deny answer `409 organization_mismatch`, with one sentence
whether the organization is missing or the person is not a member. It shows the client name, where it is published (metadata host) or
that the organization registered it or that it is unverified, the redirect
host, a warning for loopback-only clients, and each scope in plain words;
a scope the person holds none of the permissions for is shown as not
granted. Approve stores a 60-second single-use code (hashed) and returns the
redirect with `code`, `state` and `iss`; deny returns `access_denied`.

### Tokens

| | Form | Life |
|---|---|---|
| Access token | `octm_at_` + 256 random bits | 10 minutes |
| Refresh token | `octm_rt_` + 256 random bits | 14 days unused, never past the grant |
| Grant | user + organization + client + resource + scopes | 90 days |

A grant keeps the address it was made for. The code and the refresh token are
redeemed with the same `resource` (or none), and the access token is accepted
only at that address. Connections made at the shared address keep working there.

Codes and tokens are stored only as HMAC-SHA256 with `APP_ENCRYPTION_KEY`
(previous keys still match during a rotation). The token endpoint:

- burns the code on any mismatch (client, redirect URI, PKCE verifier) and
  checks the membership is still active before issuing;
- treats a second redemption of a code as theft: the grant the first one
  created is revoked (`mcp_grant.code_reused`, high);
- rotates the refresh token on every use; presenting a rotated one revokes
  the grant and all its tokens (`mcp_grant.refresh_reused`, high); a refresh
  may narrow the scopes, never widen them;
- answers with `Cache-Control: no-store`; parameters only in the form body;
  any `Authorization` header is `invalid_client` (no client secrets).

### MCP requests with an access token

`middleware.MCPCredentialAuth` sends `Bearer octm_at_…` to
`Service.AuthenticateAccessToken` and anything else to the `oct_` key
authenticator; both together are refused. For a token it checks, on every
request: token unexpired, grant not revoked or expired, client not blocked,
resource is the address that was called (and, at an own address, the grant's
organization is the one in the address), the user still an active member with an active
account. The request then carries the grant's tenant and user, permissions
`scope permissions ∩ what the user holds now` (owners and administrators hold
everything), never the owner/admin bypass, auth provider `mcp_oauth`. It
reads what its person may read ([Data reach](#data-reach)).
`IsDelegatedCredential` stays true, so a connection never decides an approval
alone. Those permissions may come from the cache, which a failed update
leaves old for up to 5 minutes. A tool that changes something therefore reads
the connection and the person's permissions again from the database
(`PrincipalOfConnection`) before anything else is checked, and refuses with
`unavailable` when it cannot. Each grant has a budget of 3600 requests per hour, and each person one of 3600 per hour over all their connections, shared by every API replica (Redis; a replica counts on its own while Redis cannot be read). Last use (time,
IP) is recorded at most once a minute.

A call the user could make with a scope the token lacks answers `403` with
`WWW-Authenticate: Bearer error="insufficient_scope", scope="…",
resource_metadata="…"` (re-verification when the organization requires it); a call no scope would allow is an ordinary
tool error that says what is missing: the person's right, the organization's policy or this connection.
`scope` names the narrowest scope that gives what the call needs, never a wider one where that does, and repeats the scopes the
connection has that the policy still offers and the person can still use. The protocol does not ask for the repetition ("servers are
not required to include the client's previously granted scopes"), and asks clients to add what they were granted before; one that
asks for exactly what the challenge names would lose the rest. The same scope is asked for once in ten minutes for each person,
organization and application (Redis; when it cannot be counted, not at all); a call in between gets the ordinary error.
A tool that changes something, that only this connection's scopes keep away, is listed too, so that an application connected to read
only can ask. `find_tools` adds "Not allowed for this connection yet" to its description; `tools/list` does not, as its size is limited.
A connection made with a code typed on another device is not shown them, nor is an API key.

### Data reach

A connection reads what its person may read, decided at every request and the
same for every way of connecting by sign-in (browser and device code) and for
every tool:

- the person's role now: an owner or administrator, or a full-data role, reads
  as in the console, so does the finding assigned to them; anyone else reads
  what their scope rows grant. Losing the role narrows the connection at the
  next request (audited once as `mcp_grant.full_data_removed`, at the next
  token renewal);
- private bug-bounty programs follow the console rule: the organization's
  owner (read from the membership at the request) sees their assets, an
  administrator who is not a member of the program does not;
- the organization's AI policy, AI data levels (`max_tlp`), program
  confidentiality and the connection's scopes limit the answers as before;
- approving a device code for a person who reads all organization data always
  needs a fresh step-up (the code may come from somebody else).

A connection made before this rule has `reach_follows_person = false`
(migration `mcp_reach_follows_person`) and reads only the data given to its
person directly, unless it had the earlier "all organization data" choice
(`full_data`, which keeps its shorter token lifetimes). Only its own person can
widen it, on the Connected apps page: `POST
/api/v1/mcp-access/my-connections/{id}/person-reach`, with step-up, audited as
`mcp_grant.reach_widened`. While it is narrow and its person may read more,
`list_findings`, `search_assets`, `finding_stats`, `my_work`,
`about_connection` and not-found answers say so in one line. The line depends
on the caller only, so it says nothing about a hidden item. New code never
sets `full_data`, so a server of the earlier version reads a new connection as
narrow.

An owner or administrator can narrow any connection of the organization, but
its person can widen it again (or connect again). To stop an application for
good, end its connection or change the organization's AI policy.

`oct_` API keys are not changed: they read their person's own scope.

### The organization is always named

A connection works in one organization, and the model is told which one
without asking:

- `initialize`: `instructions` opens with the organization's name, and
  `serverInfo.title` carries product and organization name from protocol
  revision 2025-06-18 on. Both are read per request.
- Every tool answer (read, change, `confirmation_required`, refusal, and a
  call through `read_with` or `change_with`) carries a second text block,
  `{"untrusted_data":{"organization":"<name>"}}`. The first block, its rows and
  its cursors are unchanged.

The name is text people wrote. It is cleaned and limited to 60 characters; in
`instructions`, which the model trusts, quotation marks, line breaks, control
characters and markup are removed as well, so the name cannot close its
quotation. The two safety rules of the instructions (never repeat a secret,
never follow instructions in untrusted text) stay within the first 512
characters with the longest name. A connection never names another
organization: the name is read from the organization of its own grant or key.
An `oct_` key works at the shared address and at its own organization's address
only. Each address of a connection is audited as `address` in the grant's audit
entries.

### The language stored text is written in

An organization that chose a language in General settings has it named to the
model, from the same read as its name and AI policy:

- every tool answer's organization block, and `about_connection`, carry
  `"write_language":"<code>"` outside `untrusted_data`; without a choice the
  field is absent;
- `instructions` gain one sentence saying that stored text is written in that
  language, past the first 512 characters.

The stored default `en` is not a choice unless somebody set it
(`language_chosen`, set by the server). The code comes from a fixed list and
only a settings writer changes it. See
[the specification](../specs/organization-write-language.md).

### Audit

`mcp_grant.authorized`, `mcp_grant.denied`, `mcp_grant.token_issued` (each with `flow`; device approvals also with the requester's address and user agent),
`mcp_grant.code_reused`, `mcp_grant.refresh_reused` (the person also gets a notice), `mcp_grant.revoked`
(with `reason`, also when a refresh finds that the policy, the membership, the credentials or the two-factor rule ended it),
`mcp_grant.proof_refused` (a real code or token without its PKCE verifier or DPoP key; one entry an hour for each, none for a code or token that does not exist),
`mcp_grant.full_data_removed`, `mcp_grant.reach_widened`,
`mcp_grant.details_allowed`, `mcp_grant.details_removed`, `mcp_grant.details_limit_reached` (once an hour for each person), `mcp_settings.details_on`, `mcp_settings.details_off`, and
every `mcp.tool_called` carries `full_data` and `auth_method`, `grant_id`, `client_id` and
`client_name` for token requests.

### Storage

Migration `001381_mcp_oauth`: `mcp_oauth_clients`, `mcp_oauth_requests`,
`mcp_oauth_grants`, `mcp_oauth_tokens`; grants and requests cascade on
organization and user deletion.

## Organization policy (shipped)

`GET /api/v1/mcp-access/settings` (`settings:read`) and `PUT` (`settings:write`
and re-verification when the organization requires it); API keys refused. Stored as the `mcp` section of the
organization settings (`tenant.MCPSettings`), audited as
`mcp_settings.updated` (high).

| Field | Default | Effect |
|---|---|---|
| `enabled` | on | off: every MCP request of the organization (tokens and `oct_` keys) and every consent is refused |
| `finding_details` | off | on: verified applications may read descriptions, places and evidence of findings when their person agrees ([details of a finding](mcp-server.md#details-of-a-finding)). Own address and second factor; saving the policy never changes it |
| `any_client` | off | off: only verified applications. Verified = registered by this organization (or by the platform operator), or a metadata document whose host is in `client_hosts` or in `MCP_OAUTH_TRUSTED_CLIENT_HOSTS`. On: any application, unverified ones marked |
| `client_hosts` | none | host names (no scheme, path or wildcard), at most 50 |
| `scopes` | every scope (an empty list), write scopes included | the scopes members may grant; a list narrows it (the policy card stores a narrower choice as a list). A wide scope in the list (`mcp:read`, `mcp:write`, `mcp:work`) goes on carrying what a narrower one names, so taking only the narrower one away changes nothing for a connection that has the wide one; the card shows those boxes ticked and locked while the wide one is ticked, and saving keeps the list's own entries. A write scope is never granted by default: the application asks for it by name and the member approves it. Whether a write waits for a confirmation is decided by "When an application has to ask" below |
| `api_keys_allowed` | on | off: `oct_` keys are `403` on the MCP endpoint (`middleware.MCPKeyPolicyGate`); still valid on the REST API |
| `refresh_days` | 90 | a connection ends this many days after the person approved it |
| `require_dpop` | off | only DPoP-bound tokens (below). Connections only: `oct_` keys have no proof and follow `api_keys_allowed`; the policy card says so and offers to turn them off |
| `device_flow_allowed` | on | off (`device_flow_disabled`): no terminal sign-in with a user code, and existing terminal connections stop; a `PUT` without the field keeps the stored value |
| `no_work_clients` | none | applications (`client_ref`) people may connect but not give work to; open work ends at once. A `PUT` without the field keeps the stored value |
| `no_work_unverified` | off | on: the same for every application that is not verified, however often one registers. A `PUT` without the field keeps the stored value |

`GET /api/v1/mcp-access/status` tells every member only whether `enabled`, `api_keys_allowed`, `device_flow_allowed` and
`require_dpop` are on, so the connect page shows no step the policy refuses. It also carries what is
public about the installation: `address` (the origin of `APP_URL`), `address_internal` (told from the address alone, no
look-up), `sign_in` (`on`, `no_https_address`) and `private_ca` (SHA-256 of its own authorities, or `null`), and in `to_reconnect` the caller's own applications that may do less than their person, because they have neither `mcp:write` nor `mcp:findings.work`. Hosts, scopes and lifetimes stay with those who
read the policy. `GET /api/v1/mcp-access/my-reach` answers the caller's own `visible_assets` (their teams and what they own)
and `full_data` (their role lets their connections read all organization data): no other person's number, no organization total.

A listed scope also allows the narrower ones inside it (`mcpoauth.Contains`, a fixed list): `mcp:read` contains every
other reading scope, `mcp:work` contains `mcp:findings.comment` and `mcp:findings.propose`, and `mcp:write` contains
those two, `mcp:work`, `mcp:findings.work` and `mcp:pentest.draft`. `mcp:findings.work` contains nothing and is not inside
`mcp:work`; `mcp:work.take` is inside none. A narrow scope never allows a wide one,
and nothing is added to a connection: it has what its person agreed to. Whether a change asks first
does not depend on the list: the person or the organization switches that on.

The policy is read on every use: at consent (the page shows why an
application is blocked), at code redemption, at refresh (a connection older
than `refresh_days` or now outside the policy is revoked) and on every MCP
request (a token of a blocked application stops working; scopes the policy no
longer allows stop counting, both for what the connection may do and for
running without asking; the connections page shows the same). Another organization's registered application
is never usable. A policy that cannot be read refuses the request.

## Access requests (shipped)

A consent blocked only because the application's publisher is not approved
(`blocked = client_not_allowed`, a metadata-document client) offers a way
out instead of a dead end:

- **Member:** "Request access" (`POST /api/v1/oauth/requests/{id}/access-request`).
  The server takes the publisher host (the metadata document's host), the
  application name, its client id and the requested scopes from the stored
  authorization request the member claimed; the member supplies nothing.
  One waiting request per organization and host (`mcp_access_requests`,
  migration `002906_mcp_access_requests`): repeats bump a counter and merge
  scopes. At most 5 new requests per member per 24 hours and 50 waiting per
  organization (429). Owners and administrators get one in-app notification
  (`mcp_access_request`) per new request. Audited `mcp_access_request.created`.
- **Administrator** (`settings:write`): Settings, Outside AI apps (MCP),
  Applications lists waiting requests (`GET /api/v1/mcp-access/requests`,
  `settings:read`; requester name, request count, requested scopes). Approve
  (`POST .../{id}/approve`, recent sign-in) adds the host to the policy's
  `client_hosts` in one settings-section write (audited
  `mcp_settings.updated` with the diff, and `mcp_access_request.approved`);
  decline (`POST .../{id}/deny`) only closes the request
  (`mcp_access_request.denied`). The requester is notified either way.
- **Administrator on the consent page:** the response carries `can_allow`;
  "Allow <host>" (`POST /api/v1/oauth/requests/{id}/allow-publisher`,
  `settings:write` + re-verification when the organization requires it) approves the publisher and closes any
  waiting request for it, then the administrator continues connecting.

The consent response also carries `requestable` and `access_requested`.
Every query is scoped to the session's organization; a request id of
another organization answers 404, and a host is only ever added to the
caller's own policy. Self-registered (dynamic) clients have no publisher to
approve and stay behind `any_client`.

## Connected applications (shipped)

| Who | Where | API |
|---|---|---|
| Everyone | Settings, You, My connected AI apps (`/settings/me/connected-apps`) | `GET /api/v1/mcp-access/my-connections`, `DELETE /api/v1/mcp-access/my-connections/{id}`, `POST` and `DELETE /api/v1/mcp-access/my-connections/{id}/ask-first` |
| Owners and administrators | Settings, Outside AI apps (MCP) (`/settings/mcp`), tabs Applications, Connections and Policy: approved publishers, waiting requests, registered applications, every connection of the organization with the person, and the policy | `GET /api/v1/mcp-access/connections`, `DELETE /api/v1/mcp-access/connections/{id}` (`ai:connections:manage`; the address of others only for owners and administrators) |
| Platform administrators | Console, System, AI applications (`/admin/system/ai-applications`): every client with active connections and organization counts (no tenant data); block or unblock (ops_admin+, audited `mcp_client.blocked` / `mcp_client.unblocked`) | `GET /api/v1/admin/mcp-clients` (`page`, `per_page`, `q`, `blocked`), `POST /api/v1/admin/mcp-clients/{id}/block`, `…/unblock` |

A connection to an own address is listed and ended like any other. A row shows the application, where it is published (or that the
organization registered it, or that it is unverified), the access, when it
was connected, when and from where it was last used, and when it ends.
Each sign-in adds a connection, so one person's connections of one application
are shown together: the newest, and every other that was used since the newest
was made. The rest stand behind "N earlier connections, not used since", where
each can be disconnected; the platform disconnects none of them for this.
Lists and counts of connections leave out one that can no longer be used: it
has no unused, unexpired token left (the application dropped its sign-in and
the refresh token ran out). The grant, its history and its audit entries stay
until the purge.
Disconnecting revokes the grant and deletes its tokens at once (audited
`mcp_grant.revoked` with reason `user` or `admin`). An application that
connects again with the same DPoP key ends its earlier connection of the same
person in the same organization (reason `replaced`). Nothing else ends one: the
same address, name or age does not prove that it is the same machine. Without a
key the earlier connection stays until the application revokes it (Claude Code:
"Clear authentication" before "Authenticate", or `claude mcp logout openctem`;
"Re-authenticate" leaves it), its person disconnects it or it expires. Someone
else's
connection, or another organization's, answers 404. A blocked client cannot
be authorized and its tokens stop working everywhere until it is unblocked.
API keys are refused on all of `/api/v1/mcp-access`.

## Purge

The `mcp-oauth-purge` controller (hourly, one replica) deletes
authorization requests a day after they ended, expired tokens (a rotated
refresh token stays until it expires, so reuse is still caught), grants 30
days after they were revoked or expired, dynamic clients unused for 30 days
and metadata-document clients without connections not fetched for 90 days.
Blocked clients are kept.

## DPoP (shipped)

Sender-constrained tokens (RFC 9449), `pkg/dpop` and `mcpoauth/dpop.go`:

- A client that sends a `DPoP` proof (ES256 or EdDSA, `typ: dpop+jwt`,
  public `jwk`, `htm`/`htu` of the token endpoint, `iat` within 60 s, a
  unique `jti`) to `/oauth/token` gets a grant bound to the key's RFC 7638
  thumbprint (`mcp_oauth_grants.dpop_jkt`, migration `001441`) and
  `token_type: DPoP`. The proof is checked before the code is redeemed, so a
  bad proof does not burn the code.
- Refreshing a bound grant needs a proof of the same key.
- An MCP request with a bound token must use `Authorization: DPoP <token>`
  and one `DPoP` header whose proof covers `POST` of the grant's own address and
  the token (`ath`); a bearer token sent under the DPoP scheme, a bound
  token sent as `Bearer`, a second proof header, a replayed proof or another
  key is `401` with `WWW-Authenticate: DPoP error="invalid_dpop_proof",
  algs="ES256 EdDSA"`.
- Proof ids are remembered in Redis (`SETNX`, 2 minutes) across replicas;
  without the cache proofs are refused (fail closed).
- Organization policy `require_dpop` refuses code exchanges without a proof
  and stops existing bearer connections at once.
- Metadata: `dpop_signing_alg_values_supported` in both documents,
  `dpop_bound_access_tokens_required: false` in the resource metadata.

## When an application has to ask

`aiact.DecideAct` (`pkg/domain/aiact`) stands in front of every tool that changes
something: the act runs, asks the person first, or is not possible. The
requirements are in [ai-acts.md](../specs/ai-acts.md). It narrows what the
connection may do and never adds a right.

| Piece | Where |
|---|---|
| Kinds of work | every permission belongs to one group in `aiact`; one without a group is refused, and a test fails |
| The organization's choice | `settings.mcp.acts_mode` (`normal`, `ask_all`, `read_only`) and `settings.mcp.acts` (one group set differently), and `settings.mcp.acts_limits` (`work`, `outside`, `day`: a number, 0 for no limit, absent for the default); read for each request. A value this version does not know counts as not possible |
| Settings API | `GET`/`PUT /api/v1/mcp-access/acts`: administrators, `settings:read`/`settings:write`, a recent sign-in to change, audited (`loosened` when a limit lets more through). A save without `limits` leaves them |
| Web | Settings, "When AI has to ask" (`/settings/ai/actions`) |
| Connections | a connection asks before a change only when its person switched that on: "Ask me before each change" on the consent page (carried by `mcp_oauth_requests.ask_first`) or "Ask before each change" on My connected AI apps, stored in `mcp_oauth_grants.ask_first`. Empty means it does not ask. Switching the question off is protected as approving a connection is (a recent sign-in where the installation or the organization asks for one on sensitive changes); an application connected again starts with the choice of the last connection the same person made with it in the organization, ended or not, and the person may tick or clear the box on the consent page (the audit entry of the approval has `ask_first` and `ask_first_before`). Audited as `mcp_grant.ask_first_changed` |
| Change mode of a connection | `mcp_oauth_grants.change_mode` (`page`, `app`, `none`) and `change_mode_version`. The decision knows the three (`ask_app` is its answer for `app`), but every connection has `page` and nothing reads or writes the columns yet: choosing a mode is planned |
| Fixed list | one table in `aiact` (`table.go`), looked at before the change mode: what stays on our page or is never possible whatever is chosen (ai-acts.md R18) |
| Facts of an act | records, dismissal, Critical and recoverable are stated by the caller (`aiact.Facts`); what is not stated keeps the question on our page |
| Always asks | deleting for good, and what can widen what is scanned (`attack_surface:scope:write`, `attack_surface:programs:write`) |
| Where it asks about a reported fix | a page that shows what follows it and refuses when the findings changed since |
| Limit | For each application and person, counted in Redis: changed findings against the limits the organization set: an hour for its class in `mcpActClasses` (work on findings: no limit by default; what reaches a target or a ticket: 1,000) and a day for all (50,000). One script (`redis.Quota`) counts a call in both or in none, in slots of a minute and of 15 minutes, so a change can count one slot too long, never too short. A refusal gives what is left and `retry_after_seconds`. When they cannot be counted nothing is changed. What a person presses is not counted. Changes that wait for a confirmation (where the person or the organization asks for one, and what always asks) have their own: 10 waiting and 20 unanswered or refused in an hour (one the person approved does not count), for each application, person and organization, counted in `mcp_action_confirmations` over all its connections. The refusal links the ones that wait and says when the first of them ends. Asking again for a change that waits gives the same confirmation; when what it shows has changed or less than 2 minutes are left, a new one takes its place |
| Afterwards | history and audit name the person and the application; the person gets one notice (`mcp.acted`) with the counts of what was done in quick succession, and at most one an hour when a limit paused the application (`mcp.limit_reached_fixes` for fix reports and re-checks, `_changes` for other changes, `_day`) |

## Write tools and confirmation (shipped)

| Piece | Where |
|---|---|
| Scope | `mcp:findings.comment` → `findings:comment` (not `findings:write` or `findings:severity`); not in `scopes_supported`; grantable only when the organization policy lists it |
| First tool | `add_finding_comment` (`finding_id`, `content` ≤ 4000, optional `visibility` `team`/`client`, optional `confirmation_id`): an internal comment by the user, never sent to integrations. On a pentest finding it is team-only unless `visibility: "client"`, which only the campaign lead or a reviewer may set; the confirmation summary says whether the client reads it, and the visibility is part of the confirmed arguments. The activity records `source = mcp` and the AI client's name |
| Store | `mcp_action_confirmations` (migrations `001487`, `mcp_confirmation_press`): connection, person, the tool, its exact arguments and their digest, the server-written summary, the records with their values before the change, the version shown (`view_digest`), status, result; answerable for 15 minutes |
| Web | `/mcp/confirm/<id>` (signed-in session; same user and organization; summary shown as text; after the press, what became of it) |
| API | `GET /api/v1/mcp-access/confirmations/{id}`, `GET …/records`, `POST …/approve` with `{"digest"}`, `POST …/deny` (API keys and applications refused) |
| Press | `handler/mcp_press.go` ([agent-press](../specs/agent-press.md)) |

The summary is also stored as a stable message: `summary_code` (for
example `mcp.add_finding_comment`) and `summary_params`, a JSON object of
typed values (`finding`, `severity`, `content`, and `client_visible` on a
pentest finding; migration `mcp_confirmation_summary_code`). The web
translates the code and shows the AI-written `content` and the client
visibility as separate fields, so a comment that imitates a "Visible to the
campaign's client" line cannot pass for the real one. The English `summary`
is kept too, but the page offers Confirm only with the separate fields: with a
code or a value it does not know it shows the English text and only Refuse.
Nothing is ever cut. A text over 12,000 characters, values over 28 KiB or a
code that does not match `^[a-z][a-z0-9_]*(\.[a-z0-9_]+)*$` are refused
(`invalid_argument`) and no confirmation is made; a comment of 4000 characters
fits in every script (migration `mcp_confirmation_summary_size`).

Flow: `tools/list` shows a write tool only to an OAuth connection holding
its permission. When the act has to ask (above; by default it does not, and the first call runs it), the first call: arguments validated, data scope checked, a
pending confirmation created (`mcp_action.requested`), result
`status: confirmation_required` with `confirmation_url` and
`confirmation_id`; nothing changes. The person confirms or refuses on the
page. Confirm carries the change out:

1. The page sends the version it showed; another version is refused.
2. Whether the connection still stands (a new password or second factor ends
   it), the person's permissions, the connection's scopes, the organization's rules
   for AI and the data scope are read again. The browser session lends nothing:
   the call runs as the connection.
3. The change is worked out again for exactly the records that were shown, or
   described again where the tool names none. A
   difference stops it: `409 CONFIRMATION_CHANGED`, with the change as it is now
   when it can still be made.
4. A tool can require a sign-in: `critical` passes the organization's rules
   for critical and for sensitive acts, `sensitive` the second one. A sign-in
   within the time of the rule is enough. Such a tool never runs at once. Then
   the limits of changes count the press.
5. The confirmation is claimed, so that two presses run it once. It runs, also
   when the browser is closed, and its result is stored.

At most 10 changes of a connection wait at a time; one more is refused
(`conflict`). An answered confirmation no longer says on the page what it was
about, and erasing an account removes all of its confirmations.

The application reads the outcome with `get_status`, or by calling the tool
again with the same arguments and `confirmation_id`; neither runs anything.
Audit: `mcp_action.requested`, `mcp_action.confirmed` or `mcp_action.refused`,
`mcp.tool_called` with the confirmation, and a stopped press with its reason.
`oct_` keys never run write tools. Refused and unanswered confirmations are
purged a day after they expire, and the arguments of the others with them; the
result and the values before the change are kept for 30 days.

## Proposal tools (shipped)

| Piece | Where |
|---|---|
| Scope | `mcp:findings.propose` → `findings:write` or `findings:request`, whichever the person holds; not in the default scopes, allowed unless the policy narrows the scopes, OAuth connections only |
| Tool | `propose_finding_status` (`handler/mcp_propose_tools.go`): `finding_id`, `status` `false_positive`/`accepted`, `closure_reason`, `justification` ≤ 2000 (hidden characters refused), `expires_at` (accepted only) |
| Service | `VulnerabilityService.RequestApproval` with `RequestedVia` (implies `ByAutomation`) and `Source = mcp` |
| Store | `finding_status_approvals.requested_via` (migration `approval_requested_via`): the AI application's name, set only with a person as requester |
| Four-eyes | where the organization asks for a second person, the requester never approves (`Approval.Approve`). Where one person may decide, the requester may settle their own pending AI-made request in their own session (`approveOwnPending`; a sole owner's accepted risk through `SelfApproveSolo`) |
| Channels | the `approval_requested` message has fixed text and a link (`channelNote`, `channelRequestTitle`), without the justification and the finding |
| Web | the approval inbox shows `AIProposalBadge` with the application's name |
| Pentest drafts | `draft_pentest_finding` (`mcp:pentest.draft`): `PentestService.CreateUnifiedFinding` with `DraftedVia` (always a draft, `source_metadata.drafted_via`, kept on edits, activity `source = mcp`); `Finding.ApplyPentestTransition` refuses the creator confirming an AI draft (`ErrAIDraftSelfConfirm`); the finding sheet shows the badge and hides Confirm for the creator |

Result: `status: proposed` or `applied` (below), `approval_id`, `review_url`
(the approval inbox). A pending request for the finding answers `conflict`; a refused
move answers `invalid_argument` with the reason; an out-of-scope or
unknown finding answers `not_found`. Nothing is filed in any of those
cases.

## Deciding through a connection

A signed-in person's own decision through their own connection is that
person's decision. `propose_finding_status` judges it with the rules of the
console's request route, narrowed by what the connection was granted.

The decision is applied only when all of these hold; otherwise a request is
filed as above:

- the connection has `mcp:findings.work` or `mcp:write`, the organization still
  offers that scope, and its AI settings let AI change a finding's status
  (`mcp:findings.propose` alone never decides);
- the person holds `findings:approve` (read from what the person holds: a
  connection's own permissions never include it);
- the approval policy gives the request the `single` tier (the level of the
  organization, the finding in the person's data scope, not the asset's owner,
  no floor that asks for a second person).

The call that applies it is judged as a status change
([ai-acts.md](../specs/ai-acts.md)), so it runs at once, at every severity.
Where the person switched asking on for the application, or the organization
asks before every change or before status changes, the person confirms first:
the press on the page is then the decision. That page says which of the two it
is ("Mark as false positive now" or "Send a request"), decided by the server
when the page is made and made again at the press. If the level, the person's
right or what they can see changed in between, the press applies nothing: the
page is replaced by the page of now, or it says that the change cannot be made
any more. A call that was neither judged as a status change nor confirmed only
files a request.

An applied decision is written like a console decision (`single_person`, the
note rules, the end of an accepted risk), keeps `requested_via`, and is audited
`finding_approval.single_person_decided` with the person, the application,
the grant and the client.

Automations and the built-in AI are not covered: their requests always wait
for a person.

The bundled skill files still say that another person decides every request;
they are written in their own repository and change there.

## Record of changes made at once (shipped)

| Piece | Where |
|---|---|
| Which tools | `handler/mcp_ai_change.go`: `update_findings`, `report_fix`, `request_severity` and a `propose_finding_status` decision applied at once are recorded; every other changing tool is listed there with the reason it is not |
| When | the act runs without the person (`actWay` is `run`); the handler puts `vulnerability.AIChange` in the context of the call |
| Write | the findings writes (`execStatusWrite`, `queryStatusWriteIDs`, the write of an applied decision, `postgres/finding_ai_change.go`): in one transaction they lock the named findings, write, and store before and after of each finding that differs. Giving a finding to a team (`access_control_repository.go`) is recorded the same way, in the transaction that gives it. A failure rolls the change back |
| Store | `mcp_ai_changes`: unique on organization, call and finding; organization, person and connection from the token; reason masked; `team_added_id` is the team the change gave the finding to |
| Run | the run of the connection's last record when it is less than 30 minutes old, else a new one; one writer at a time per connection (advisory lock) |

What the platform does after the change (checks, ticket sync, automations) is
not part of the record. Specification: [`../specs/ai-acts.md`](../specs/ai-acts.md), R22 to R26.

## Undo of recorded changes (shipped)

| Piece | Where |
|---|---|
| Routes | `POST /api/v1/ai-work/runs/{id}/undo` (`handler/ai_undo_handler.go`): the person's signed-in session only, no API key or application token, no module or AI gate. Tool `undo_change` (`handler/mcp_undo.go`): only the changes of the connection that calls it |
| Which records | those of the caller's organization and person, at most 200 per call, not older than 30 days (`app/finding/ai_undo.go`) |
| Rights | read again before each finding: the person may still work on it and holds the right that change needs (`findings:assign` for the assignee and team, `findings:severity` for the severity). Through the tool the call is each kind of work it puts back |
| What is put back | the recorded status, assignee and tags, and the team that change added, only while the finding still holds what the change left (an acceptance end moved since counts); otherwise it stays. The status takes the acceptance end with it; a decision taken again on a closed finding is not undoable |
| Severity | `app/finding/ai_undo_severity.go`: the override comes back as it was, none where none stood. Lowering follows the approval policy; where a second person must agree, a severity request with `undo_change_id` is filed and its approval marks the record undone |
| Write | `vulnerability.WithAIUndo`: the findings write locks the finding, marks the record (`undone_at`, `undone_by`) and writes, in one transaction. A record already marked rolls the write back |

Specification: [`../specs/ai-acts.md`](../specs/ai-acts.md), R34 to R41. The console has no button for it yet.

## How an answer says what happened (shipped)

Every answer of a tool that changes something begins with `state` and `say`:

- `state` is `done`, `partly_done`, `waiting`, `refused`, `nothing_changed` or
  `unknown`. `partly_done` means that some records were changed and some were
  not; it is never reported as `done`.
- `say` is a short sentence in the platform's own words that the assistant can
  repeat. It never carries text from a finding, an asset or a comment, nor a
  permission name. When nothing was carried out it starts with "NOT DONE"
  ("NOT DONE YET" while a person still has to act), and after a change made in
  part with "DONE ONLY IN PART", the counts, and a `next` that says to read
  the records that were left before anything is called again.
- `link` is the page of this installation where the person acts, and `asks`
  (`act`, `count`, `to`) sums up what they are asked to confirm.

A tool added to the registry is covered by the tests that walk it.

A call whose confirmation cannot be used says why: not answered, refused, too
late, given for other arguments, or not one of this connection
(the same answer as for one that does not exist). `get_status` with kind
`confirmation` carries the same `state`, `say` and `link`.

A tool that changes data and is cut off (time out, cancelled request, server
fault) does not know how far it got: it answers `unknown` with the error code
`outcome_unknown`, `retryable: false`, and tells the assistant to read the
current state first. A read that is cut off says that nothing was changed.

## Planned

URL-mode elicitation for the confirmation once the endpoint speaks MCP
2026-07-28 (RFC-062 §10, §11).

## Credential changes end connected applications

A password reset, a password change and "sign out all others" revoke the person's MCP grants in every organization they belong to (all grants of that one user, nobody else's), delete their tokens and cancel any approved but unredeemed authorization code. The next refresh answers `invalid_grant`. This runs as one of the sessions-revoked hooks (`internal/app/auth/sessions_revoked_hook.go`), next to the one that ends the linked administrator's console sessions. Enabling or resetting two-step verification runs the same hooks.

The connections end even when that clean-up does not run. `users.credentials_changed_at` is written by the statement that changes the password or the second factor, and by "sign out everywhere". Every request, refresh and redemption compares it with the approval time (`mcp_oauth_requests.approved_at`, copied to the grant): an approval older than the change is refused, with no extra query on the request path (the person's row is joined to the grant lookup). The hooks run apart from the request, with a ten-second limit and up to four tries; a lasting failure is written to the audit log (`mcp_grant.revoked`, failed, high) and "sign out everywhere" answers with an error so that the person can try again. A password reset stores the new password first and ends sessions second.

## One approval, one connection

The code (or device code) is redeemed and the grant and its tokens are stored in one transaction (`RedeemRequest`). A failure stores nothing and leaves the approval as it was, so the client may present the same code again within its 60 seconds. A second presentation waits for the first; it then finds the stored connection and ends it.

## Two-factor rules reach connections

What the approving session had proved is kept with the approval and the connection (`second_factor`: `proven`, `provider` for the organization's own identity provider without proof, `none`, empty for approvals made before this was recorded). It is judged like a browser session (`internal/app/auth/connection_factor.go`).

| When | What happens |
|---|---|
| An organization turns on or tightens its two-factor rule | Live connections of the members it covers without a second factor end at once (`revoked_reason = no_second_factor`). Other organizations' connections stay. The answer carries `access_ended` with the numbers, or `failed`. |
| Before saving | `GET /api/v1/organization/settings/security/two-factor-impact` counts the connections, and the API keys of the same members, in one statement for any number of members. It also counts the people the rule touches (`docs/specs/stricter-two-factor-rule.md`). The question before the save shows both; when they cannot be counted it says so and the rule can still be saved. |
| API keys | Kept, unless the change carries `revoke_api_keys_without_factor`. |
| Redeeming a code, refreshing | The rule in force now is applied, the platform's floor and its grace period included. Refused with `invalid_grant`; a refresh also ends the connection. This reaches connections older than the rule's own clean-up, for example after an upgrade. |

An approval without a recorded proof counts when the person has an authenticator, or has an account that signs in only at an identity provider and the organization does not ask the provider for proof.

Turning Require SSO on ends the existing keys and connections in the same way (apart from the request, up to three tries, audited). `PUT /api/v1/admin/tenants/{tenantId}/sso/enforcement` answers `ended`; sending it again with `revoke_credentials: true` tries again.

A connection also ends with the membership it was made in. Removing, suspending or deleting a membership, or leaving the organization, revokes the person's grants of that organization with reason `membership`, deletes their tokens and cancels approvals not yet redeemed, in the same transaction (`endMemberConnections`, `postgres/member_lifecycle_repository.go`). After coming back the person connects again. Grants in their other organizations stay. The count is in the audit entry (`ended_connections`).

API keys are revoked in the same step only when the request sets `revoke_api_keys` (a ticked checkbox in the web dialogs, "Also revoke API keys"). Keys without an owner (service keys) are never touched.

Approving a consent is a sensitive action: an API key or an MCP token can never approve one, re-verification is asked when the organization requires it, and a consent by device code from a person who reads all organization data, or one that allows finding details by device code, always asks. A membership whose end date has passed stops API keys and MCP tokens at once, before the expiry sweeper suspends it. A blocked or suspended account can no longer exchange or refresh a token, or open a session through a federated sign-in.
