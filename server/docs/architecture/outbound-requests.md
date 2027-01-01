# Outbound requests

Many features make the API connect to an address that someone other than the
operator chose: an organization's webhook, Slack, Teams or Telegram channel,
Splunk collector, Jira or GitLab server, SMTP relay, S3 bucket, OpenID Connect
provider, AI endpoint or rule-source repository, and the documents a sign-in or
an MCP client names. Each of these is a way to make the platform's network
position act for the caller. This page describes the one guard every such
connection goes through.

## Threat model

- **Who chooses the destination:** an organization member with the right
  permission (integrations, settings), a platform administrator, a CI provider
  through its OpenID Connect issuer, or data the platform reads (DNS records,
  documents fetched from a URL).
- **What they want:** the cloud metadata service (instance credentials), the
  platform's own services (database, Redis, the sensor gateway, the signer),
  other services on the operator's network, or another organization's private
  services on a shared instance; a port scan of any of them; or a slow
  destination that ties up workers.
- **What the guard guarantees:** a connection is made only to an address that
  passed the policy, decided on the address the connection actually uses.

## The guard (`pkg/httpsec`)

| Rule | How |
|---|---|
| Decision at dial time | The dialer resolves the host once, checks every answer, and connects to a checked address itself. It never hands the host name to the system dialer, so a second DNS answer (rebinding, TTL 0) cannot change the destination. Every connection is checked, including each redirect hop and every new connection of a pooled client. |
| Blocked ranges | Always: loopback, link-local and cloud metadata (IPv4 and IPv6), CGNAT, `0.0.0.0/8` and `::`, multicast, reserved and broadcast, IPv4-compatible and IPv4-mapped forms, and the NAT64, 6to4 and Teredo carriers that embed an IPv4 address. Private ranges (RFC 1918, ULA) unless the installation opened them ("Private network destinations" below). The table agrees with the sensors' deny list (`ctis/addrscope`); the security lint fails when they drift. |
| Platform services | Never, whatever range is opened and with `PrivateAllowedHTTPClient` too: the addresses of the platform's own services. At start-up, and again every minute, the server resolves its database and cache hosts (`DB_HOST`, `REDIS_HOST`), the web and gateway health URLs (`SYSTEM_WEB_HEALTH_URL`, `SYSTEM_GATEWAY_HEALTH_URL`), the hosts in `OPENCTEM_HTTPSEC_PLATFORM_HOSTS` and the addresses of its own network interfaces, and adds them to the never-reachable list (`httpsec.SetPlatformServiceAddrs`, reason `platform_service`). An address seen once stays on the list, and a failed lookup keeps the previous list, so a service that moves or a DNS failure never unblocks one. Without it, a private range opened for one organization's GitLab that also holds the platform's container network (for example `172.16.0.0/12`) would let every organization's webhooks reach the database. On a single-host install the host's own address is on the list: a self-hosted service on the same machine as the API is not reachable by outbound calls. |
| Blocked names | `localhost` and the metadata aliases, in any case and with a trailing dot, before any lookup. |
| Schemes | http and https only. Rule sources: https only, and go-git has no ssh, `git://` or `file://` transport registered. |
| Proxies | A guarded client's direct transport never takes a proxy from the environment. Proxies come only from the outbound routes ("Outbound proxy" below), which check the destination before the proxy sees it. |
| Redirects | Each hop is dialed through the guard again. The default policy also refuses https to http and stops after 5 hops. Clients that carry a credential either refuse redirects or follow only https hops through the guard (Jira, DefectDojo). |
| Errors | A refusal says only that the destination is blocked (`ErrBlockedDestination`); a lookup failure says only that the host does not resolve (`ErrUnresolvable`). Neither names the resolved address or the platform's resolver, so a probe of chosen host names cannot map the internal network. |
| Bodies | Responses are read through `httpsec.ReadLimited` or `httpsec.DecodeJSON` with a cap, and an upstream body is never copied into an error (security lint rules 8 and 9). |

Clients:

- `SafeHTTPClient`: public addresses and the ranges the installation opened.
- `RequestPolicyHTTPClient`: the private-range decision is taken per connection
  from the request context (`WithInstancePrivate`), for features that allow
  private hosts per organization (rule sources); no connection reuse across
  requests.
- `PrivateAllowedHTTPClient`: every private range, for a destination a platform
  administrator set (the platform AI endpoint). The never-reachable list
  (hard-blocked ranges and platform services) still applies. Never for an
  organization's value.
- `PublicOnlyHTTPClient`: public addresses over https, whatever the
  installation opened, and no redirects. For the address of a sign-in provider
  that an organization enters itself. It takes the route of the sign-in providers;
  its outcomes are counted in a class of their own. `CheckPublicURL` checks the
  shape of such an address without a lookup.
- `SafeDialContext` and `ResolveSafeHost`: the same checks for transports that
  are not plain HTTP (SMTP, a custom TLS client).

## Private network destinations

A self-managed install often has its GitLab, Jira or mail relay on a private
address. Private ranges are opened in two places, and the guard allows the
union of both:

| Source | Where | Applied |
|---|---|---|
| Set on the server | `OPENCTEM_HTTPSEC_ALLOW_PRIVATE_CIDRS` | at start-up; a change needs a restart |
| Opened in the console | console System > Private networks (platform setting `network.private_destinations`) | at once on the server that saved it, within 15 seconds on the others |

- The guard reads one immutable snapshot of the policy (an atomic pointer) on
  every check, and the dialer checks every connection again at connect time,
  so a change applies from the next connection and a check never mixes two
  lists. When a change closes a range, the idle keep-alive connections of
  every client built by `pkg/httpsec` are closed, so none is reused into the
  closed range; requests in flight finish. A transport built elsewhere around
  `SafeDialContext` keeps its idle connections until they time out. Each
  server reloads the stored list every 15 seconds
  (`privatedestinations.Service.Start`); a refresh that read the list before a
  save on the same server does not apply its older copy over the save. A
  database error keeps the list in force, and a stored list that no longer
  passes the checks opens nothing.
- Console rules: at most 32 ranges, each inside `10.0.0.0/8`,
  `172.16.0.0/12`, `192.168.0.0/16` or `fc00::/7`; an IPv6 range must be
  `/48` or narrower (one site); a range inside a never-reachable range (the
  IPv6 cloud metadata addresses) is refused. The widest IPv4 range is a whole
  private block (`10.0.0.0/8`); the console asks for a second look at
  anything wider than `/24` (IPv4) or `/64` (IPv6). Each range may carry a
  note (plain text, one line, at most 100 characters).
- Never reachable, whatever either source says: loopback, link-local and
  cloud metadata, CGNAT and the other ranges in the table above. They are
  checked before the opened ranges.
- With `SIGNUP_MODE=open` (anyone may create an organization) the console
  opens no range: a change that lists one answers 409
  `PRIVATE_RANGE_OPEN_SIGNUP` and a stored list is not applied, the same rule
  that refuses `OPENCTEM_HTTPSEC_ALLOW_PRIVATE_CIDRS` at start-up.
- `OPENCTEM_HTTPSEC_ALLOW_PRIVATE=1` (every private range) stays a
  development-only switch: the API refuses to start with it in any other
  `APP_ENV`.

Who may change it. An opened range is reachable by every organization's
webhooks, integrations and CI connections, so the change is the platform
owner's: permission `platform.settings.network` (granted to the platform owner
role only), a fresh step-up code and a reason. The change is a critical
admin audit row with the previous and new lists (`previous_ranges`,
`ranges`, and the server's ranges for context), and every administrator is
told. Tenant sessions never reach the console API; a console role without
the permission reads the list but cannot change it.

Test a destination. `POST /api/v1/admin/settings/private-destinations/test`
with `{"host": "gitlab.example.com"}` resolves the name (or reads an IP
literal) and reports each address: `allowed` (public), `allowed_private`
(which range opens it and whether it is set on the server or in the
console), `blocked_private` (the `/24` or `/64` that would open it) or
`hard_blocked` (why: loopback, link-local, cloud metadata, ...). It only
resolves: it never connects to the host. It takes the same permission as a
change and is limited to 10 tests a minute per administrator.

| Method | Path | Permission |
|---|---|---|
| GET | `/api/v1/admin/settings/private-destinations` | `platform.settings.read` (any administrator) |
| PUT | `/api/v1/admin/settings/private-destinations` | `platform.settings.network` + fresh step-up + reason |
| POST | `/api/v1/admin/settings/private-destinations/test` | `platform.settings.network`, rate limited |

## Outbound proxy

An installation inside a corporate network often reaches the internet only
through a proxy. The outbound routes send the platform's own outbound HTTP(S)
requests directly or through an operator proxy, per destination class.

Every client built by `pkg/httpsec` names its class (`httpsec.ForClass`;
`ClassOther` when it names none) and, when its destinations are fixed in code
or set by the operator or a platform administrator, `httpsec.PlatformChosen()`:

| Class | Clients |
|---|---|
| `source_control` | GitHub, GitLab, Bitbucket, Azure DevOps, the GitHub App, rule sources over git |
| `ai` | AI providers (platform and organization keys) |
| `ticketing` | Jira |
| `imports` | DefectDojo, bug bounty platforms |
| `notifications` | Slack, Teams, Telegram, webhooks, Splunk HEC, the platform alert webhook |
| `identity` | organization SSO (OIDC, SAML metadata), social sign-in, the console's own identity provider, CI identity tokens, CAPTCHA verification, MCP client metadata |
| `public_data` | vulnerability feed, release feed, program feed, content packs, public lookups |
| `other` | organization file storage, anything untagged |

E-mail (SMTP) is never proxied: a web proxy does not carry it. The platform's
own services, system probes, the audit sink and the trace exporter stay direct.

The client's transport reads the routes in force on every request (an atomic
snapshot, `httpsec.SetRoutes`), so a change applies without a restart; a new
route table closes idle connections. Each class follows the main proxy, goes
direct, or uses another proxy. Proxy schemes: `http`, `https` (TLS to the
proxy) and `socks5`; sign-in is Basic (or SOCKS5 user and password).

Where the routes come from: the console setting System > Outbound connections
(platform setting `network.outbound`, `internal/app/outboundproxy`) once it is
saved in console mode; before that, or after "Server settings" is chosen, the
environment's routes. The console setting holds the proxies (passwords
encrypted with `APP_ENCRYPTION_KEY` in one value, write-only, covered by
`cmd/rekey`), the default route, a route per class, the reach-directly list,
the names the proxy may look up and the CA bundle. A change needs
`platform.settings.network`, a fresh step-up and a reason; it is audited
critical (passwords recorded as changed or not, the CA bundle by subject and
SHA-256) and every administrator is told. The saving server applies it at
once, the others within the console cache bound. A saved value that cannot be
used never turns into another way out:

| What cannot be used | What happens |
|---|---|
| The proxy passwords do not decrypt (a changed `APP_ENCRYPTION_KEY`) | connections through a proxy that has a user name are held; direct routes, private addresses, reach-directly names and proxies without a user name go on |
| The saved value does not decode or validate | every connection of a kind not set to Directly is held (all of them when the value cannot be read at all) |
| The setting has not been read since start (the database is not answering) | outbound connections are held and the read is retried every second for the first minute |
| The setting was read before and the database is now away | the routes in force stay |

A held connection is refused with its own error, not sent directly and not
through the environment's proxy. Held notifications wait without using a try.
The outbound connections page and System status say so, and the platform
administrators are told once per saved version. `server doctor` reports the
same for the server's key. E-mail is not affected. To end the hold, enter the
password again and save, or choose the server settings.

The page's Test sends one GET through a class's route (saved or draft
settings) and reports `httpsec.ClassifyEgress`'s code, never the body,
addresses or credentials. A test needs no step-up, so in a draft a saved
proxy password is reused only when the proxy keeps its saved scheme, host and
port; a draft that moves a proxy elsewhere is tested without a password unless
it carries its own.

The environment's routes: `OPENCTEM_EGRESS_PROXY` / `OPENCTEM_EGRESS_NO_PROXY`,
else the standard `HTTPS_PROXY` / `NO_PROXY`, read once at start-up; the
deprecated `OPENCTEM_HTTPSEC_FEED_PROXY` routes `public_data` only, when neither
is set. A malformed value of the platform's own variables stops the start,
and the refusal never repeats the password.

The standard variables are read as other tools read them, so a server's usual
settings never stop the start by themselves (`egress_env.go`):

| `NO_PROXY` / `no_proxy` entry | Read as |
|---|---|
| name, `.suffix`, `*.suffix`, address, CIDR | as on the Reach directly list |
| `*` | every destination direct, with a warning (the proxy is then unused) |
| `10.*`, `192.168.*`, `192.168.1.*` | the `/8`, `/16` or `/24` range |
| `host:8443`, `[v6]:443` | that port only |
| a name with `_` | that name |
| anything else (`<local>`, a dash range), entries after the first 100 | skipped, with a warning |

`OPENCTEM_EGRESS_NO_PROXY` and the console list refuse all but the first row.
A skipped entry opens nothing: the destination is judged like any other.
Warnings are logged at start and shown in `environment_warnings` of
`GET /api/v1/admin/settings/outbound-connections` while the server settings
are in force. `HTTPS_PROXY` / `https_proxy` without a scheme is read as
`http://`; a value that still is not a proxy address stops the start, so the
server never goes out directly where a proxy was asked for.

| Rule | Why |
|---|---|
| The check made when an address is saved uses the same decision as the request (`httpsec.CheckDestination`, with the destination class and options of the client that will connect) | an address that is accepted is one that can be called, and one that can be called is accepted |
| Before a request goes to a proxy: a dangerous name or a blocked address literal is refused; the name is resolved locally and any blocked answer refuses it | the proxy must never be a way into a range the direct dial refuses (metadata, loopback, platform services, closed private ranges) |
| A private address, or a name with a private local answer (a range the installation opened), goes direct | internal services never leave through the proxy, and need no Reach directly entry |
| A name the server cannot resolve goes to the proxy only for a platform-chosen client, or, for an `https` address, when it is a known public service of the class (`httpsec.KnownServices`; for object storage also the Amazon S3 host names) or on the administrator's list of names the proxy may look up (that list does not count for `PublicOnlyHTTPClient`); otherwise it is refused as unresolvable (`ProxyLookupError`, which an organization sees as "does not resolve") | the proxy may resolve names inside networks the server cannot see; an organization member must not reach them through a name only the proxy knows |
| A name the server resolves to public addresses is pinned: the proxy is asked to connect to the first checked address (`CONNECT 203.0.113.10:443`, SOCKS5 by address), never to the name; TLS server name, certificate check and the `Host` header keep the name. Only the allowed unresolvable names above go to the proxy by name | the proxy cannot resolve a tenant-chosen name (webhook, tracker, import URL) again to an internal address (rebinding, split-horizon DNS) and so bypass the guard |
| Every proxied request is a tunnel (CONNECT), plain `http://` destinations too; the proxy must allow CONNECT to the destination port | one pinned path; no absolute-form request the proxy would resolve itself |
| Reach directly entries (host, `.suffix`, address, CIDR) and loopback names take the guarded direct dial | internal mirrors and services |
| The proxy itself may be on a private address; loopback, link-local, metadata and platform service addresses are refused | it is the operator's own setting; the never-reachable list stays |
| TLS is end to end (CONNECT); the CA bundle, when set, is trusted on proxied connections only, beside the system roots | a TLS-inspecting proxy needs it; direct connections never trust a custom root |
| A proxy that answers 403 to an address is asked once more by name, only when the destination could have gone by name had the server not resolved it (the rows above). When that works, this server asks that proxy by name for 10 minutes, or until the routes change; the page shows "This proxy decides by name" | many proxies allow by name and refuse every address; no destination that may not go by name ever does |
| A proxy's refusal of CONNECT is `ProxyRefusedError` (407: sign-in), a proxy that cannot be reached is `ProxyUnreachableError`; `httpsec.ClassifyEgress` names the problem for administrators, and tells apart a proxy that only offers a Windows sign-in (NTLM or Kerberos, `proxy_auth_windows`) | set-up problems are told apart from the destination's |
| What a proxy answers to CONNECT is never read as the service's answer: a connection test reports that the platform's network did not allow the connection and that the token was not checked (`INTEGRATION_NETWORK_REFUSED`), and a proxy 5xx or an unreachable proxy reports the service as unreachable | nobody replaces a good token because of a proxy |
| Errors through a proxy lose the proxy password; logs show `scheme://host:port` only | credentials stay out of logs and stored statuses |
| Each class counts outcomes on this server (`httpsec.EgressStatus`: last success, last failure and its problem, counts over 24 hours) | an outbound path that stopped working is visible |
| Signatures do not change: bundles are verified against the pinned root key whatever path delivered them | the proxy is a transport, never a trust anchor |

Residual risk: a name the server cannot resolve and that is allowed by name
(platform-chosen clients, known services, the administrator's list) is
resolved by the proxy; the proxy should still refuse internal destinations
itself.

## External attack-surface sync

[External attack-surface sync](external-asm-sync.md) adds no outbound
connection of the platform: the mailbox (a bucket or an HTTPS outbox) is
read and written by one of the organization's relay sensors in a signed
job, and the platform only receives the sealed objects that sensor uploads.
The platform never learns the mailbox's location or credentials (it sends a
mailbox name the relay host maps to its own settings).

## Destinations that do not go through it

Only addresses the operator sets in the server's environment: the audit-log
sink, the sensor transport probe, the scan-zone resolver, the signer socket, the
operator's own S3 storage and the internal relay. Each is listed with its
reason in `server/scripts/security-lint.sh`.

## Key files

- `server/pkg/httpsec/ssrf.go`: ranges, dialer, clients.
- `server/pkg/httpsec/private_policy.go`: the private-range snapshot, console
  range checks and the resolve-only destination test.
- `server/internal/app/privatedestinations/`: the console setting (store,
  audit, refresh on every server).
- `server/pkg/httpsec/egress.go`, `egress_transport.go`, `egress_status.go`: outbound routes, the
  proxy decision and per-class status; `feed_proxy.go`: `FeedHTTPClient` and the legacy feed proxy.
- `server/pkg/httpsec/public_only.go`: the client for an address an
  organization enters for its sign-in provider.
- `server/pkg/httpsec/bypass_test.go`: the bypass suite (address spellings, host
  spellings, schemes, redirects, proxy environment, error text).
- `server/internal/infra/fetchers/git_snapshot.go`: rule-source fetches.
- `server/scripts/security-lint.sh`: the CI rules that keep every outbound client
  on the guard.
