# SAML 2.0 SSO (Service Provider)

> Per-tenant SAML login, parallel to the OIDC SSO path. RFC-009 Phase 9d/9e.
> OpenCTEM acts as a SAML **Service Provider (SP)**; the tenant's IdP (Okta,
> Microsoft Entra ID, etc.) is the Identity Provider.

## Status

- **9d (shipped)** — per-tenant config + SP metadata + admin CRUD + the shared
  federated-login seam.
- **9e (shipped)** — SP-initiated login (`GET /api/v1/auth/saml/{connection}/login`),
  Assertion Consumer Service (`POST /api/v1/auth/saml/{connection}/acs`) and SP
  metadata (`GET /api/v1/auth/saml/{connection}/metadata`): the IdP-side
  `ServiceProvider` is built from the stored certificate, the assertion
  signature, conditions and `InResponseTo` (replay) are validated, and a
  session is issued via `SSOService.CompleteFederatedLogin`.
- **Sign-in page (shipped)** — an enabled, complete connection (IdP entity id,
  SSO URL and certificate set) is listed by `GET /api/v1/auth/sso/providers?org=`
  as `{"id": "<connection key>", "provider": "saml"}`, after the organization's
  OIDC providers. The sign-in page shows a "Continue with your organization"
  button that visits `/api/v1/auth/saml/<key>/login` (with `?reauth=1` in
  step-up mode). The key is the connection id (or a frozen legacy key), the
  same value the IdP already holds in the SP metadata; listing grants nothing,
  because the ACS keeps every check. Email-first discovery routes a verified
  domain of a SAML-only organization to SSO, and the SAML connection counts as
  a usable SSO path for Require SSO. A disabled or incomplete connection is not
  listed. An unknown organization answers an empty list after the same lookup
  on a random id.
- **Hardening (shipped)** — one signed assertion, SHA-1 refused, assertion-ID
  replay cache, certificate expiry alerts (see below).

Only a platform administrator configures an organization's SAML provider, in
the admin console; each change needs an organization owner's approval under
**Settings → SSO approvals**.

## Components and trust

The setup procedure (platform admin, Entra admin, organization owner) and the
OIDC variant are drawn in
[configure-entraid.md](../how-to/configure-entraid.md#how-it-fits-together).

```mermaid
flowchart LR
    B["Browser"]
    subgraph OC["OpenCTEM API"]
        L["GET /auth/saml/{connection}/login<br/>AuthnRequest + request id cookie"]
        ACS["POST /auth/saml/{connection}/acs<br/>strict checks + replay cache"]
        MD["GET /auth/saml/{connection}/metadata<br/>(public, APP_URL based)"]
        IMP["POST /admin/tenants/{id}/sso/saml/idp-metadata<br/>(platform admin, parse only)"]
        CFG[("saml_providers: entity ID, sign-in URL,<br/>1 to 5 public signing certs, domains, role")]
    end
    IDP["IdP (Entra ID)<br/>holds the private signing key"]
    B -- "1 start" --> L
    L -- "302 redirect binding" --> B
    B -- "2 AuthnRequest" --> IDP
    IDP -- "3 form POST SAMLResponse" --> B
    B -- "4 SAMLResponse" --> ACS
    IMP -- "https only, SSRF guard, 1 MiB, 10 s" --> IDP
    ACS --- CFG
    IMP -. "admin saves via PUT /sso/saml<br/>(owner approval when the org has an owner)" .-> CFG
```

OpenCTEM holds no IdP secret for SAML: only public certificates. The API never
calls the IdP during sign-in (no artifact binding); every protocol message
travels through the browser. There is no single logout: Entra sends none, and
access ends through SCIM, member removal or session expiry.

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    box OpenCTEM API
    participant API as SAMLHandler and SSOService
    participant R as Replay store (Redis or in-process)
    end
    box Identity provider
    participant E as SAML IdP (Entra ID)
    end
    B->>API: GET /api/v1/auth/saml/{connection}/login (loginRL)
    API->>API: org to tenant, saml_providers row exists and enabled (else ErrSAMLDisabled)
    API-->>B: 302 HTTP-Redirect binding, cookie saml_authn_{org} = request id, 300 s, SameSite=None
    B->>E: AuthnRequest (ForceAuthn when reauth=true)
    E-->>B: SAMLResponse (auto-submitting form)
    B->>API: POST /api/v1/auth/saml/{connection}/acs (body 1 MiB, no CSRF, no crossSite)
    API->>API: parseStrictResponse - one Assertion with its own signature by one of 1-5 certs, no SHA-1, no EncryptedAssertion
    API->>API: audience = SP entityID, destination = ACS, NotBefore and NotOnOrAfter (180 s skew), InResponseTo in cookie
    API->>R: SET NX saml:aid:{tenant}:{sha256(id)}, fail closed
    break any check fails, replay, stale ForceAuthn, Entra tid mismatch, or provider disabled
        API-->>B: /login?error=saml_failed (reason only in the log)
    end
    API->>API: identity key = tenantid/objectidentifier (Entra) else persistent NameID, scope_tenant_id = org
    break no stable key and the connection does not keep the email rule (legacy_email_match false)
        API-->>B: /login?error=saml_no_stable_id
    end
    API->>API: completeFederatedLogin(key) - member, or email match with DNS-verified domain, or JIT (auto_provision, verified domain, AllowedDomains)
    break password account, not a member and no JIT, domain not verified, awaiting approval
        API-->>B: /login?error=link_required, not_member, domain_not_allowed or awaiting_approval
    end
    break email already bound to another subject at this IdP, or no key for an account with a subject in this org (ErrFederatedIdentityConflict, not mapped)
        API-->>B: /login?error=saml_failed
    end
    API->>API: createSession(auth_method saml, idp_tenant = org), MFA evidence when AuthnContext is multi-factor, audit auth.login
    API-->>B: refresh, access and tenant cookies, 302 into the app
```

## Config (9d)

`saml_providers` (in the `001146_baseline` migration), one row per tenant, **disabled by
default** — an operator enables SAML only after validating it against their IdP:

| Field | Meaning |
|-------|---------|
| `idp_entity_id`, `idp_sso_url` | IdP issuer + SSO redirect endpoint |
| `idp_certificate` | IdP signing certificates (one to five concatenated PEM blocks) — the trust anchors for assertion signatures; any one verifies |
| `allowed_domains` | email-domain allow-list (empty = any) |
| `default_role` | role for auto-provisioned users: `viewer`, `remediator` or `member` (anything else is refused on save) |
| `auto_provision`, `enabled` | provision-on-login + master switch |

Admin API (platform admin console, RFC-022):
`GET`/`PUT`/`DELETE /api/v1/admin/tenants/{tenantId}/sso/saml`. The PUT
validates the certificates (every block a parseable PEM X.509 certificate, at
most five, at least one unexpired) and the role. Several certificates carry the
IdP's signing-key rollover: the current and the next key are both trusted, so
the IdP can switch keys without a sign-in outage. A signature must then name
its certificate in `KeyInfo` (every common IdP does); a signature without one
verifies only against a single configured certificate. On an
organization that has an owner, the PUT does **not** change the live config: it
stores a pending change (202) that an owner approves or rejects (RFC-022
revision 8; see `sso-authentication.md`). The organization owner sees the new signing
certificate's SHA-256 to compare with their IdP. An organization without an
owner yet gets it applied directly.

## SP metadata

`GET /api/v1/auth/saml/{connection}/metadata` (public) returns the SP metadata XML the
admin registers with their IdP. The SP entity id / ACS URL are
`<origin>/api/v1/auth/saml/{connection}/{metadata,acs}`.

The metadata asks for a `persistent` NameID (`NameIDFormat`): an immutable user id, never the
email address. The AuthnRequest's `NameIDPolicy` names no format (unspecified), so an identity
provider that keys people some other way is not refused for the request itself; what counts is
the assertion (see Stable user id below).

The metadata's `validUntil` (365 days ahead) is the document's freshness: it is regenerated on each download, and the IdP copies the entity ID and ACS URL once. The date to watch is the IdP signing certificate, which OpenCTEM warns about (see Certificate expiry).

### Addresses are keyed by connection, never by the organization's slug

`{connection}` is the SAML configuration's random id (`saml_providers.id`).
The public routes find the configuration from the path only: by id, then by a
frozen legacy key; the organization's current slug is never read. So a rename
moves nothing, and an organization that takes a slug another one gave up
cannot receive that organization's sign-in posts. The certificate, the
audience (entity ID), the ACS URL and the replay scope all come from the
connection the path names, never from the message.

- **Before the first save.** `GET /api/v1/admin/tenants/{tenantId}/sso/saml/sp-metadata`
  only reads: it returns the metadata and the addresses (`entity_id`,
  `acs_url`, `login_url`, `connection_key`, `legacy`, `has_address`) of the
  configuration or of a created address, and `has_address: false` when
  neither exists. The administrator creates the address with
  `POST /api/v1/admin/tenants/{tenantId}/sso/saml/address` (a console write:
  SSO step-up and the console audit, action `organization.saml_address_create`),
  which reserves the connection id (`saml_connection_ids`); the first saved
  configuration takes it, so the addresses registered at the IdP stay valid.
  Building or validating a configuration never writes: without a reservation
  the first save gets a new id. The console shows these addresses; it never
  builds them itself.
- **Deleting the configuration retires its address**: the configuration and
  the reservation are deleted in one transaction, and a new configuration
  gets a new id.
- **Configurations that existed before connection ids** keep the address they
  had (deprecated). Migration `20261126024604_saml_connection_addresses` copied
  each one's slug at that moment into `saml_providers.legacy_path_key`; the
  key is frozen (a rename does not change it) and only that configuration
  answers on it, by id or by the legacy key, with its legacy entity ID and
  ACS URL. Each sign-in through a legacy address logs a warning naming the
  connection. New configurations never get a legacy key. To move a legacy
  connection to a permanent address, delete it and configure it again, then
  register the new metadata at the IdP.
- **RelayState** is empty: nothing is read back from it.
- Metadata answers for any well-formed key (a UUID or slug syntax), known or
  not, so the route does not reveal which connections exist; login and ACS
  answer the same `saml_failed` redirect for unknown, disabled and malformed
  keys.

### The public origin comes from configuration only

The origin of every SP URL, and so the audience, recipient and destination an
assertion must carry, is the origin of `APP_URL`. Nothing of a request takes
part: not `Host`, not `X-Forwarded-Host` or `X-Forwarded-Proto`, also not
from a trusted proxy. A request header that chose the origin would choose the
audience the SP checks, and an assertion the IdP issued to another service
provider could then be replayed at the ACS.

| `APP_URL` | Mode | SAML origin |
|---|---|---|
| set | any | the origin of `APP_URL` |
| unset | production | none: sign-in and the ACS redirect to `/login?error=saml_failed`, the metadata route answers 409 `SAML_PUBLIC_URL_UNSET`, and the server refuses to start while any organization has SAML sign-in enabled (the error names `APP_URL` and the number of organizations) |
| unset | any other | `http://localhost:<SERVER_PORT>`, with a warning in the log |

The start-up check counts enabled rows of `saml_providers`
(`internal/server/saml_public_url.go`); a SAML configuration enabled later on
a production server without `APP_URL` stays refused at request time.

The console downloads the same document from
`GET /api/v1/admin/tenants/{tenantId}/sso/saml/sp-metadata` (`TenantsRead`):
JSON `{filename, xml, base_url}`, built on `APP_URL` only (the console reaches
the API through its own site, so the request host is not where the IdP posts);
409 `SAML_PUBLIC_URL_UNSET` without it. The console form shows the SP URLs on
the same origin.

## Importing the IdP's federation metadata

`POST /api/v1/admin/tenants/{tenantId}/sso/saml/idp-metadata` (`TenantsSSOWrite`,
super admin with step-up, audited as `organization.saml_metadata_import`) takes
`{"metadata_url": "https://..."}` or `{"metadata_xml": "..."}` (exactly one) and
returns `{idp_entity_id, idp_sso_url, idp_sso_binding, idp_certificate,
certificates[]}`. **It stores nothing**: the console fills the form, and the
administrator saves through `PUT …/sso/saml`, which waits for an owner. There
is no second write path, and no automatic refresh from the URL (a refreshed
certificate would change who may sign in without an owner's approval).

| Threat | Control |
|--------|---------|
| SSRF through the URL | https only, no userinfo, length ≤ 2048; `httpsec.ValidateURL` on the URL and on every redirect hop; fetched with `httpsec.SafeHTTPClient` (resolve once, dial the vetted address); https→http redirects refused; 10 s timeout |
| Oversized or slow document | 1 MiB cap on the fetch (`io.LimitReader`) and the upload; the JSON body is capped too |
| XXE, entity expansion | every token is scanned before decoding; any `DOCTYPE` (or other directive) is refused, so no entity is ever declared; nesting depth ≤ 32; strict UTF-8 parser |
| Wrong document | root must be `md:EntityDescriptor`, or `md:EntitiesDescriptor` holding exactly one; an `IDPSSODescriptor` for the SAML 2.0 protocol is required |
| Wrong trust anchor | certificates come only from that `IDPSSODescriptor`'s `KeyDescriptor`s with `use="signing"` or no `use` (never encryption keys, never other role descriptors such as WS-Federation); each must parse as X.509; expired or not-yet-valid ones are dropped; at most five |
| Sign-in URL | the `HTTP-Redirect` endpoint, else `HTTP-POST`; https only |

A refusal answers 422 `SAML_METADATA_INVALID` (or 502 `SAML_METADATA_UNREACHABLE`)
with `details.reason` (`doctype`, `not_metadata`, `no_signing_certificate`,
`url_blocked`, …); the document and the URL are never echoed. A signature on
the metadata itself is not required: the platform administrator chose the
source, and the owner approves the resulting certificate (shown by SHA-256).

## Stable user id

A returning person is found by a stable key, scoped to the organization whose certificate
signed the assertion (`user_identities.scope_tenant_id`), never by the email address alone:

- Entra ID: `tenantid/objectidentifier`, counted only when the assertion's Issuer is that
  directory's STS (Entra sends the object id whatever NameID the application uses);
- any other identity provider: a NameID in the `persistent` format.

An assertion without a stable key (an `emailAddress`, `transient` or `unspecified` NameID from
a provider other than Entra ID) is refused with `saml_no_stable_id` ("set the SAML NameID
format to Persistent"). This holds for connections that existed before the upgrade too: there
is no email-matching grace period (`saml_providers.legacy_email_match` is false for every row;
only an operator can set it in the database, and any save clears it). Even then the email never
opens an account that already has a stable key recorded in the organization
(`ErrFederatedIdentityConflict`). The console reminds admins of a saved connection to set the
NameID format to Persistent. Owner break-glass (password plus second factor) is unaffected, so an
organization that requires SSO is never locked out by this rule.

The first sign-in that carries a stable key records it on the account (after the
existing-account checks: member of the organization, DNS-verified email domain, no password).
From then on that key finds the account, whatever email the identity provider sends, and an
assertion naming the account's email with another key, or with none, is refused. A key bound
in one organization never finds an account in another.

## Federated-login seam (shared with future SAML ACS)

`SSOService.CompleteFederatedLogin(tenant, email, name, defaultRole, autoProvision)`
is the shared tail for any externally-authenticated identity:

- find-or-create a **claimable passwordless** local user (same shape as an
  invite / SCIM-provisioned user, so it can later set a password or be claimed);
- **account-takeover guard** — a password-backed local account is **rejected**
  (a federated assertion must not log into someone's password account);
- the session is stamped `auth_method = saml` and `idp_tenant_id = <this
  organization>`: it counts as an SSO sign-in (exempt from SSO enforcement and
  the 2FA requirement) for this organization only. Exchanged for any other
  organization the account belongs to, it is handled like a password session —
  see [sso-authentication.md](sso-authentication.md#how-a-sessions-login-method-is-recorded);
- an **existing** account is admitted only when it is already a member of the
  organization **and** its email domain is DNS-verified for that organization.
  Membership alone is not enough: users are global, an organization can make
  someone a member (accepted invitation, SCIM, admin add) without owning their
  identity, and the session is exchangeable for every organization the account
  belongs to. Without the domain check, an organization holding its own IdP
  signing key could sign in as any passwordless member and pivot into their
  other organizations;
- a brand-new email is admitted only through just-in-time provisioning:
  `auto_provision` on, the email domain DNS-verified for the organization, and
  inside the organization's `Security.AllowedDomains` (RFC-025). Otherwise the
  login is refused before any account is created; the membership gets
  `default_role` (default `viewer`; `owner` is coerced to `viewer`);
- issue the OpenCTEM session (reuses the SSO `createSession`).

The SAML ACS (9e) calls this after validating the assertion. The ACS parses the
posted form itself (`r.ParseForm`, body capped at 1 MB): crewjam reads
`SAMLResponse` from `r.PostForm`, and before RFC-025 the form was never parsed,
so no SAML sign-in could succeed. The crypto
(XML-dsig signature verification) is handled by `github.com/crewjam/saml`, not
hand-rolled. The API imports it as `github.com/openctemio/saml`, a public fork
of v0.5.1 (BSD 2-Clause licence and attribution kept) with one patch that
binds the subject identifier and condition elements by namespace and checks
the optional ones for nil (GO-2026-6909, sent upstream as crewjam/saml#674).
The fork is imported directly, not through a `replace` directive, so a custom
build that depends on the core gets the patched code too. Move back to the
upstream module once a release carries the fix.

## Response hardening

Design: research/232 D7 (identity providers), threat-model rows T9, T10 and T12.
The library validates the signature, conditions, audience, destination and
`InResponseTo`; the ACS adds what it leaves optional, in
`internal/app/auth/saml_strict.go`, before and after the library runs:

| Check | Rule | Why |
|-------|------|-----|
| One assertion | the `samlp:Response` holds exactly one plaintext `saml:Assertion` and no `EncryptedAssertion` | the library returns the first of several, a signature-wrapping surface |
| Signed assertion | the assertion carries its own enveloped signature, verified against the configured certificate, even when the response is signed too | the library checks either the response or the assertion signature, not both |
| No SHA-1 | any `SignatureMethod` or `DigestMethod` based on SHA-1, anywhere in the document, refuses the response (also enforced in the library's signature hook) | SHA-1 collisions are practical |
| Assertion shape | exactly one `saml:Issuer` (not empty), one `saml:Subject` and one `saml:Conditions` as direct children of the assertion; at least one `SubjectConfirmation`, each with exactly one `SubjectConfirmationData`; at most one subject identifier; no `NameID`, `EncryptedID`, `BaseID`, `Conditions`, `AudienceRestriction`, `Audience`, `SubjectConfirmation`, `SubjectConfirmationData` or authentication-context element outside the assertion namespace | the library dereferenced the missing elements without a nil check (a panic after the signature check), and bound those elements by local name in any namespace, so a foreign `NameID` became the subject (GO-2026-6909) |
| Statements in the SAML namespace | `AuthnStatement`, `AttributeStatement`, `Attribute` and `AttributeValue` outside the assertion namespace refuse the response | the authentication time, the second-factor evidence and the identity attributes are read from these elements |
| Audience | the `Conditions` hold at least one `AudienceRestriction`, and every one of them names this service provider's entity ID | the profile requires the restriction, and several restrictions apply together; the library accepts an assertion with none, or with any one that matches |
| Bearer confirmation | every `SubjectConfirmation` uses `urn:oasis:names:tc:SAML:2.0:cm:bearer` | the Web Browser SSO profile; this service provider proves no other method |
| Issue time | an assertion issued more than the 180 s clock skew in the future is refused | the library checks only that it is not too old |
| One binding per prefix, no DTD | a namespace prefix declared for two different namespaces anywhere in the document, or a document type declaration, refuses the response | every reader of the response (these checks, the signature library, the SAML library) then binds each element to the same namespace; SAML has no use for a DTD |
| No panic | a panic inside the library parse is a refusal, not a server error | defence for any other unchecked path in the library |
| Replay cache | the assertion ID is recorded with `SET NX` under `saml:aid:{tenant}:{sha256(id)}` until the latest of `IssueInstant` + 90 s and every `NotOnOrAfter`, plus the 180 s clock skew and 2 min (capped at 24 h); a second sighting is refused | `InResponseTo` and the single-use cookie bind a response to one browser, the cache to one use |
| HTTP-POST only | a `SAMLart` artifact is refused | resolving one makes the server call out; no artifact endpoint is advertised |

The replay cache **fails closed**: if Redis returns an error, the sign-in is
refused. A deployment without a Redis client keeps the IDs in process (single
replica only) and logs a warning at start. Every refusal is logged with its
reason; the browser sees the same generic SAML error.

Signature-wrapping regression cases live in `TestSAMLXSWCorpus`
(`internal/app/auth/saml_strict_test.go`). A comment inside a signed NameID
(dropped by canonicalization, so the signature still verifies) never truncates
it: the whole signed value is read (`TestSAMLNameIDCommentInjectionReadsWholeValue`).
Assertion-shape cases (missing Issuer, Subject, Conditions or confirmation
data; foreign-namespace identifiers and conditions) are in
`internal/app/auth/saml_shape_test.go`: each response is signed by the IdP
key, since only a signing-key holder can send one. The audience, bearer,
issue-time, statement-namespace, prefix and DTD cases are in
`internal/app/auth/saml_hardening_test.go`.

The ACS binds `InResponseTo` to the AuthnRequest ID in the request-tracking
cookie. A missing or empty ID binds nothing, so a response that answers no
request (an unsolicited, IdP-initiated one) is refused.

## Certificate expiry

Signature checks fail once the IdP certificate expires, so an unnoticed
expiry stops every SAML sign-in.

- `PUT …/sso/saml` refuses a certificate that has already expired.
- The admin read view returns `certificate_not_after` (RFC 3339): with several
  certificates, the soonest expiry among the unexpired ones (the alerts below
  use the same certificate).
- The `saml-cert-expiry` controller (every 6 h) reads every **enabled** config,
  500 organizations per page by tenant id, and
  alerts the organization's owners, in-app (system alert, High) and by email,
  when the certificate reaches 30, 7 or 1 day(s) before expiry and when it has
  expired. `saml_providers.cert_expiry_notice_days` (migration `003295`) keeps the
  tightest level sent, so each level is sent once; saving a different certificate
  resets it. Only the owners of the organization that owns the certificate are
  told.

## Test sign-in

A platform administrator proves a SAML connection works before turning it on,
without saving, without the owner's approval and without signing anyone in.

1. The console calls `POST /api/v1/admin/tenants/{tenantId}/sso/saml-tests`
   with the identity provider values it is about to save (or none: the saved
   ones). The values follow the save rules; the sign-in URL must be an absolute
   http(s) address. The organization needs a SAML address. Answer: a test id
   a one-time token valid 10 minutes and the address on the public origin to
   post it to, `/api/v1/auth/saml/{connection}/test`.
2. The console posts the token as the form field `token` into a popup. It is
   never put in a URL, so no log, history or Referer carries it. It is
   consumed on first use
   (the store keeps only a SHA-256 of the token) and must be opened at its own
   connection's address. It sends the browser to the identity provider with a
   normal AuthnRequest and the normal request-tracking cookie.
   The popup starts on the console's own `/saml-test-window`: an empty form,
   no script, and the only console page whose `form-action` lets a form leave
   (https; http too when the app itself is http). Browsers apply that rule to
   the redirect to the identity provider as well, so it names a scheme. The
   console posts only to the origin in its own `NEXT_PUBLIC_APP_URL`, never to
   one from the API's answer or the draft, and cuts `window.opener` first.
3. The identity provider posts to the connection's ACS. The ACS looks up the
   request ID from the cookie; when it names a test request (single use), it
   runs every check of a sign-in with the tested values (signature, issuer,
   audience, destination, InResponseTo, replay cache, Entra tenant agreement,
   stable subject) and records the result. It then stops: no session, cookie,
   user, membership or identity binding. The browser gets a fixed page that
   shows nothing from the response.
4. The console reads `GET .../sso/saml-tests/{test_id}`: `pending`, `passed` or
   `failed` with a reason (`invalid_response` with the refusing check,
   `no_email`, `no_stable_id`, `entra_mismatch`), the e-mail, its domain and
   whether the domain is verified for the organization, and the kind of stable
   subject. Only the administrator who started the test, in that organization,
   can read it (anything else is 404); results expire after 30 minutes. The
   result never carries the assertion, its attributes or error text.

Records live in Redis when it is configured (any replica can finish a test),
otherwise in process (single replica only, like the replay cache). Starting a
test is audited (`organization.saml_test`) and needs
`platform.tenants.sso.write`; it changes nothing, so it needs no step-up. The
test form and the ACS share the federated sign-in rate limits.

## Code map

| Piece | Where |
|-------|-------|
| Config domain + repo | `pkg/domain/samlprovider/`, `internal/infra/postgres/saml_provider_repository.go` |
| Service (config + metadata) | `internal/app/auth/saml.go` (`SAMLService`) |
| Federated-login seam | `internal/app/auth/sso.go` (`SSOService.CompleteFederatedLogin`) |
| HTTP | `internal/infra/http/handler/saml_handler.go`, routes in `routes/auth.go` |
| Response hardening, replay cache | `internal/app/auth/saml_strict.go` |
| IdP metadata import | `internal/app/auth/saml_idp_metadata.go` |
| Test sign-in | `internal/app/auth/saml_test_signin.go`, `internal/infra/http/handler/saml_test_handler.go` |
| Certificate expiry alerts | `internal/app/auth/saml_cert_expiry.go`, `internal/infra/controller/saml_cert_expiry.go` |
| Migration | `001146_baseline` (table), `003295_saml_cert_expiry_notice` |

## Default role of just-in-time members

An SSO provider (OIDC or SAML) may
only provision **viewer** (the default), **remediator** or **member**
(`tenant.JITRoles`, decision B18). `remediation_lead` and `admin` are
refused when the provider is saved, and a provider stored before this rule
with `admin` provisions viewers: an IdP misconfiguration must not mint
administrators. Admins are promoted explicitly.
