# AI context masking

Status: shipped (masker, data classes, bundle builder, run map store, policy
and preview API). Planned: the AI analysis executor that uses the bundle and
the run map for every AI result, the console page, and resolution at the tool
boundary of an analyst worker's sandbox.

Every context bundle the platform builds for an AI agent's analysis
(`internal/app/aianalysis`) is pseudonymised, and so is the AI triage prompt
(`aitriage.buildTriagePromptSafe`, see [ai-triage.md](ai-triage.md)): it keeps
its own layout but masks its free-text fields with a masker made by
`aibundle.NewMasker` from the same input (policy, organization and asset names)
an AI agent's run uses. The model
sees typed placeholders instead of hosts, addresses, e-mail addresses, user
and organization names, URL parameters and ticket ids; secrets never reach it
at all. The platform alone keeps the mapping and turns the model's output
back into real values. Key code: `pkg/aimask` (masker), `internal/app/aipolicy/classify.go`
(data classes), `internal/app/aibundle` (bundle builder),
`internal/app/aimaskmap` and `ai_mask_maps` (run maps),
`internal/app/tenantai/masking.go` (policy and preview).

## Placeholders

| Value | Placeholder | Reversible | Found by | Structure kept |
|---|---|---|---|---|
| Registrable domain | `DOMAIN_<s>` | yes | subject identifiers, host pattern checked against the public suffix list | labels in front stay (`api.DOMAIN_K3F9QA`) unless the policy masks them |
| Internal host (single label, `.local`, `.internal`, `.corp`, `.lan`, `.home`, `.intranet`, `.localdomain`, `.private`, `.test`) | `HOST_<s>` | yes | subject identifiers, pattern | none |
| IP address | `IP_PUB_<s>`, `IP_PRIV_<s>`, `IP_LOOP_<s>`, `IP_LINK_<s>`, `IP6_...` | yes | parse | the address class; for each network in the bundle a trusted fact `IP_PRIV_x is in CIDR_PRIV_y/24` |
| Network | `CIDR_PUB_<s>/n`, `CIDR_PRIV_<s>/n` | yes | parse | prefix length |
| E-mail address | `EMAIL_<s>` | yes | pattern | none |
| User name | `USER_<s>` | yes | the subject's own people only (seeded) | none |
| URL path id, query value | `ID_<s>`, `PARAM_<s>` | yes | URL parse: numeric, UUID, long hex or token-like segments; every query value | scheme, path shape, query keys |
| Organization, customer, term | `ORG_<s>` | yes | the organization's name and the terms the administrator adds | none |
| Ticket id | `TICKET_<s>` | yes | `KEY-123` shape, public identifier schemes (CVE, CWE, GHSA, vendor advisories, algorithm and standard names) excluded | none |
| Secret: credential, token, private key, cookie, session id, `Authorization` value, URL password, secret query value | `SECRET_<n>` | **never** | the shared secret patterns (`pkg/safetext`), PEM blocks, secret query keys | a trusted fact `SECRET_n: <type>, <length> chars` |
| Input text that already looks like a placeholder | `LIT_<s>` | yes (back to the literal) | the placeholder pattern, matched before anything else | the model never sees a placeholder the platform did not issue |

`<s>` is derived per run: the first characters of `HMAC-SHA256(run key, prefix
|| 0x00 || normalised value)` in base32 (always holding a digit, so a
placeholder is never an ordinary word), lengthened on a collision inside the
run. The run key is 32 random bytes that never leave the platform. Same
value, same placeholder within a run; the same value is a different
placeholder in another run or another organization; a placeholder says
nothing about its value.

Detectors run in a fixed priority on the original text, and a span claimed by
one is never touched by a later one: placeholder-shaped input, private key
blocks, URLs (host, ids, parameters, secret parameters), other secrets,
seeded subject identifiers (longest first, word bounded, case-insensitive),
e-mail addresses, networks, addresses, host names, ticket ids. File names
whose suffix is also a country domain (`app.py`, `README.md`) and dotted
version numbers are left alone in free text.

### What stays readable

What a check is about often stands beside a secret or looks like an address. For every AI feature:

- **Names in code.** In lines of code (`Masker.MaskCode`) a dotted name such as `req.query.name` stays when it stands where the
  language has an identifier, outside strings and comments, and none of its parts, read forwards or backwards
  (`com.example.app`), is a name of the organization: an asset, a parent domain of one, or the e-mail domain or dotted name of a
  member. `aimask.CodeNames` lists the names of the finding's lines and of the code of its data flow, `MaskingService.BundleInput` looks them up (`OwnNamesRepository`, one
  organization only). A name that was not looked up is masked, also when the look-up fails or domains of new assets are still
  being worked out. Languages: JavaScript, TypeScript, Python, Go, Java, Kotlin, Scala, C, C++, C#, Rust, Swift, Dart, Ruby.
  Other files, YAML and environment files among them, and an excerpt whose quoting cannot be told (it begins inside a
  comment, markup, patterns, here documents) are masked like any text.
- **Cookies.** The name stays, and of a cookie that is set `Path`, `Expires`, `Max-Age`, `Secure`, `HttpOnly`, `SameSite`,
  `Priority` and `Partitioned` in their standard form. The value and anything unknown is a secret, `Domain` a host.
- **Names.** The value behind a name that ends in the name of a secret is a secret, also with words in front of it
  (`DB_PASSWORD=`, `db-password:`, `dbPassword=`, `PGPASSWORD=`, `{"db_password": ...}`), and so are the values in a list or object there. What
  says how things are set stays: `password: required`, an empty value, a reference (`${DB_PASSWORD}`, not one with a default), a
  path (`/run/secrets/db`), and the type and description of a field in a schema. `pkg/safetext/testdata/secrets.json` holds both
  lists.
- **Links.** The password in a link is a secret (`https://user:password@host`), and so is the user name when it is a token: long
  and with letters and digits, or beside an empty password, `x-oauth-basic` or `x-token-auth`. `git@`, `oauth2:`, an e-mail
  address and a host name there stay. A secret is masked whole, also when a link stands beside it or in it, and a secret in the user name, path, query or
  fragment of a link is a secret there too. `pkg/safetext/linksample` holds the samples every place that masks text is
  tested with.
- **Versions.** In the version lines of a package (`Masker.MaskPackage`) `2.2.8.1` is no address.
- **Protocols.** `SSH-2.0` and other banners with a version are no tickets.
- **Marks of the cleaner** of recorded evidence stay as they are.

A name of another organization that stands as an identifier in code is readable by this rule; in a string, a comment and every other
text it is masked.

## Data classes

Every bundle field has a class (`internal/app/aipolicy/classify.go`); a field
missing from the registry is tenant-only and never sent.

| Class | Fields |
|---|---|
| public | CVE, CWE, OWASP, known exploited, used by ransomware, EPSS |
| internal | title, description, advice on the fix, severity, CVSS, source, tool, file and line, reachability from the internet with its reasons, data exposure (left out when it is "none", because nobody said it), compliance, priority class, priority reason (untrusted text: people write names of rules), asset name, type, criticality, environment, exposure, package versions (only with the evidence switch) |
| restricted | code snippet; the scanner's message about a line of code; request, answer and scanner output (only with the evidence switch) |
| tenant_only | anything not registered |

The message and the advice are the scanner's words. Known forms of keys and
tokens are taken out of them, they stand in a fence like every other text, and
they are no evidence: a quote from them cannot carry "likely false positive". Of
other sources than code no message is sent, because it can hold output of the
tool. A leaked secret sends neither. Code: `aievidence.ScannerWords`.

What a scanner recorded (request and answer, output of the tool, package
versions) goes only to a connection for which an administrator turned it on;
the switch is off by default and ends when the provider, the address, the model,
the sign-in, the extra headers, the certificate authority or the mark changes. Before masking, login data is taken out for every model, also for one
that gets real data: cookies, tokens, passwords, the bodies of a sign-in. What
cannot be cleaned with certainty is left out, a long text is cut around the
place the check matched, and the prompt says what is missing. Code:
`internal/app/aievidence`; rules: [ai-evidence.md](../specs/ai-evidence.md).

The use case's ceiling decides which fields go; the others are listed as
withheld. Internal fields are masked under the organization's policy;
restricted fields are always masked with every class on. A leaked-secret
finding never sends its snippet, whatever the ceiling. The AI egress policy
(campaign TLP limit, campaign AI switch) is checked first: a refused finding
gets no bundle at all.

## The bundle

`aibundle.Builder.Build` returns the masked fields, the prompt section
(platform facts first, then the fields; untrusted text inside a per-request
nonce fence after the cleaner (`aiprompt.Clean`, [spec](../specs/ai-injection-safety.md)) shared
with AI triage in `internal/app/aiprompt`), a digest (`sha256` over the
canonical JSON of the masked fields and facts), the fields sent and withheld,
the data class, whether injection markers were found, and the masker that
holds the mapping.

## Run maps

`ai_mask_maps` keeps one row per run: the run key and the reversible
placeholder map, each AES-GCM encrypted with `APP_ENCRYPTION_KEY` (in the
rekey registry). Rows are scoped by organization (a run id of another
organization is not found), expire after `AI_MASK_MAP_TTL` (default 7 days)
and are purged hourly by `ai-mask-map-purge`; they go with the organization.
Secrets are never in the map. Nothing sends a map to a model or a worker.

AI triage keeps no run map row: its masker lives in memory for one request
(a fresh key each time, so a retry gets new placeholders), the answer is
unmasked before it is validated and stored, and the map is dropped.

## Turning output back into real values

`aimask.Unmasker.Unmask` replaces every issued placeholder in model output
with its value. A placeholder the run never issued (forged, invented, or
another run's) stays visible as text and is reported: the caller stores the
result for a person's review and never applies it. `UnmaskStrict` refuses any
unknown placeholder, for a typed field that must hold a real value.
`SECRET_n` is never resolved. `LIT_x` resolves back to the literal input.

## Tool boundary (planned for analyst workers)

The model sees and passes placeholders. The signed investigation grant will
carry, for the subject only, bindings from the exact masked form to the real
target (`db01.corp.DOMAIN_K3F9QA -> db01.corp.example.com`,
`Masker.BindingsFor`). The tool boundary resolves a masked target only when
that whole form is bound (`aimask.ResolveForGrant`): another host under the
same domain placeholder, a raw value, another run's placeholder, a secret or
a literal is refused before any connection, so the model never gets a raw
target and cannot redirect a tool.

## Real data for one connection

Masking is a setting of the connection a request goes to
([spec](../specs/ai-masking-per-connection.md)). Callers pass the connection
they are about to use (`tenant.AISettings.Connection`, or
`tenant.AIWorkerConnection`) to `tenantai.MaskingService.BundleInput`, and get
that connection's masker policy (`tenant.AIMaskingPolicy.MaskerPolicyFor`).

| Connection | Can get real data |
|---|---|
| the organization's own OpenAI-compatible model | yes, once an administrator allows it |
| the platform's model, a named hosted provider, AI workers, unknown | no |

- **Real data** sends names, addresses, people and code as they are, restricted
  fields included; the data class ceiling and the egress policy still decide which
  fields go. Secrets stay `SECRET_n`.
- **Secret values too** is a second choice on top. The masker keeps what it sent
  in memory, and its `Unmasker` replaces each value, and the parts of a key or
  cookie, with `[REDACTED]` in the output. The stored run map never holds a
  secret, so output of such a run must go through the live unmasker. It is about
  the title, the description and other names of a finding: credentials in lines of
  code (`pkg/codesecret`), in recorded evidence and in a scanner's message or
  advice are taken out for every model, whatever is chosen. In recorded evidence a
  value taken out in one place is taken out of all recorded texts of the finding
  (`internal/app/aievidence/hidden.go`). A long code that nothing names is taken out
  when it has small and capital letters and digits; a code in hexadecimal or base32
  stays, because a checksum looks the same. The code of
  a leaked-secret finding is still never sent.
- The permission is stored in `tenant_ai_settings.masking` under
  `connections.own` with the provider and address it was given for, and counts for
  exactly those. `Save` of the AI settings removes it in the same statement when
  the source, provider or address changes; `AllowRealData` writes it only while
  the connection is the one that was confirmed. `SetRealSecrets` changes only the
  choice about secret values, and only inside a permission that is still stored,
  so a choice turned off at the same moment stays off.
- The platform's model can be one of these connections while a platform
  administrator has marked it as internal (`platformai.MarkInternal`, console,
  System > AI provider; [spec](../specs/ai-internal-platform-model.md)). The mark sends
  nothing: it has a random id and belongs to one address, and an organization's
  choice, stored under `connections.platform`, names that id. Another address or
  removing the mark ends every choice without a write in any organization.
  `tenantai.WithInternalModel` adds the mark to the settings of whoever sends
  data, and the AI client asks for it again before every call
  (`llm.ErrConnectionChanged`: nothing is sent). While a model is marked this also
  holds for organizations that did not choose: a request that is under way when the
  address changes ends, and triage tries it again.
- A caller that makes several model calls asks `MaskingService.RealData` again
  before each one.
- Input shaped like a placeholder is escaped in every setting.

## Policy and preview

Settings > AI > Data masking (API):

| Route | Gate | What |
|---|---|---|
| `GET /api/v1/organization/settings/ai/masking` | owner or admin, `settings:read` | classes, label switch, terms |
| `PUT /api/v1/organization/settings/ai/masking` | owner or admin, `settings:write`, recent sign-in | replace the policy; audited `ai_settings.masking_updated` (high), `loosened` flags a change that masks less; term values are counted, never logged |
| `POST /api/v1/organization/settings/ai/masking/real-data`, `.../real-data/secrets` | owner or admin, `settings:write`, step-up whatever the policy | names the confirmed provider and address and sends `connection.version` as shown (409 `AI_CONNECTION_CHANGED` when they changed, or without a version); audited `ai_settings.real_data_allowed` or `real_secrets_allowed` (critical), owners and administrators are told |
| `DELETE` of the same | owner or admin, `settings:write` | masks again from the next model call; audited `ai_settings.real_data_stopped` |
| `POST /api/v1/organization/settings/ai/masking/evidence` | owner or admin, `settings:write`, step-up whatever the policy | names the connection, provider, address and mark shown (409 when they changed); audited `ai_settings.evidence_allowed`, critical |
| `DELETE` of the same | owner or admin, `settings:write` | counts from the next model call; audited `ai_settings.evidence_stopped` |
| `POST /api/v1/organization/settings/ai/masking/preview` | owner or admin, `settings:read` | the masked bundle of one finding the caller can read (data scope and pentest campaign rules), placeholders with their class only, fields sent and withheld; nothing goes to a model and the map is discarded; audited `ai_settings.masking_previewed` |

Classes an administrator may leave readable in internal data: `hosts`, `ips`,
`emails`, `users`, `url_params`, `orgs`, `tickets`. Secrets and restricted data
are not configurable. Up to 200 terms of 3 to 128 characters. The stored form
lists the classes turned off, so a class added later is masked by default.

## Threat model

| Threat | Control |
|---|---|
| A provider or a provider-side leak exposes the organization's hosts and people | values never leave the platform; the key and map stay encrypted on the platform |
| Linking placeholders across runs or organizations | per-run keyed hash; no global dictionary |
| A secret in finding text reaches a model or comes back in output | secrets replaced before sending, never kept in the map, never resolved |
| Hostile input forges a placeholder to make the platform resolve it (token injection) | placeholder-shaped input becomes `LIT_x` before masking |
| The model invents a placeholder or reuses another run's | unknown placeholders are reported and never resolved; strict fields refuse them |
| The model redirects a tool to another host | only the grant's exact bound forms resolve at the tool boundary |
| One organization reads another's map or previews another's finding | every query scoped by organization; preview uses the caller's own data scope (404 otherwise) |
| Real data is allowed for one address, then the address is pointed elsewhere | the permission is bound to provider and address, ends on any change of either or of the source, and is compared with the connection in hand at every request |
| A model repeats a secret it was given | removed from every output by the live unmasker; the preview never shows one |
| An administrator quietly turns masking off | recent sign-in, high-severity audit row flagged `loosened` |

## Residual risk

- **Context re-identification**: surrounding text (product names, versions,
  paths, error messages, a rare combination of technologies) can still point
  to an organization for someone who knows it. Masking lowers the risk; the
  data class ceiling and the organization's consent stay the main controls.
- Subdomain labels are kept by default (`payroll.DOMAIN_x`); the label switch
  masks them.
- Pattern detection misses formats it does not know (a host inside a base64
  blob, a name written unusually). Seeded subject identifiers are always
  masked; free text is best effort.
- A secret the model changes before repeating it (another encoding, spaces
  between the letters) is not recognised when secret values are sent.
- Lengths and counts stay visible (number of hosts, a secret's length).
