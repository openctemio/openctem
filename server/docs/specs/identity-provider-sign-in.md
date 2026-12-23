# Sign-in with an identity provider: set-up that proves itself

- Status: Building
- Design: [SSO architecture](../architecture/sso-authentication.md), [SAML](../architecture/saml-sso.md)

## Problem

An administrator who connects an organization to its identity provider over
OpenID Connect (OIDC) learns that a value is wrong only when people cannot sign
in. SAML has a test sign-in; OIDC has none. Entra ID asks for a directory GUID
although people know their domain. Client secrets expire without a warning. A
provider other than Entra ID, Okta or Google Workspace cannot be connected over
OIDC. A SAML certificate change needs a manual import. The provider's groups
cannot decide a person's role unless SCIM is set up.

Solved when an administrator can test, before saving, every connection the
console offers, and no connection stops working on a date nobody was told about.

## Requirements

Delivered in this order, one pull request each (server and web may be split).

**A. Test sign-in for OIDC**

- **R1.** An administrator with the SSO permission can test the values in the
  form, before saving, with the connection off or a change waiting for approval.
- **R2.** The test runs the same checks as a sign-in (state, browser binding,
  PKCE, nonce, signature, issuer, audience, verified e-mail, allowed domains).
- **R3.** A test creates no session, user, membership, identity link or change.
- **R4.** The result names the person, the domain and whether it is verified, or
  gives one reason from a fixed list, shown as one sentence naming the fix.
- **R5.** A stored client secret is used only with the stored directory or
  organization address. With another one, the secret must be entered again.
- **R6.** Secrets, tokens, codes and provider text never appear in an answer, an
  address, the audit log or the server log.

**B. Entra ID by domain**

- **R7.** The directory field accepts a GUID or a domain. A domain is resolved to
  its GUID once, and the person sees the GUID before saving. The GUID is what is
  stored, approved by the owner and pinned at sign-in.
- **R8.** `common`, `organizations`, `consumers` and a domain that does not
  resolve to one directory are refused with a message that says to enter the GUID.
- **R20.** When the domain later resolves to another directory, the console says
  so and nothing changes.

**C. Client secret expiry**

- **R9.** An OIDC connection can hold the date its client secret expires. The
  console shows the date and a warning from 30 days before.
- **R10.** Owners are told in the app and by e-mail at 30, 7 and 1 days and on
  expiry, once per level per secret, as for SAML certificates.
- **R11.** Replacing the secret without a new date clears the old date and its
  notices. An expired date never blocks sign-in by itself.

**D. Any OpenID Connect provider**

- **R12.** "Other OpenID Connect" needs an issuer address, a client ID and a
  secret. Endpoints and keys come from the issuer's discovery document.
- **R13.** The document's issuer must equal the configured one exactly and every
  endpoint must be https; otherwise saving is refused with the reason.
- **R14.** A person is identified by issuer and subject. The e-mail must be
  asserted as verified.

**E. SAML metadata refresh**

- **R15.** A connection imported from an address keeps that address and reads it
  again every 6 hours. A new signing certificate is added next to the old ones
  and one the metadata no longer lists is removed, without a new approval, only
  when all of these hold: the address is the exact https address an owner
  approved, no redirect leads to another host, the entity ID is unchanged, the
  sign-in address stays on the approved host, and at least one certificate
  stays. Each change is audited and the owners are told.
- **R16.** Anything else (every certificate replaced at once, another sign-in
  host or entity ID) is not applied: an owner is asked to approve it.
- **R17.** A failed or empty read changes nothing and never breaks sign-in: the last
  good copy stays, and the certificate expiry notices still run.

**F. Groups decide the role**

- **R18.** An organization can map a group or app role sent at sign-in to a role.
  It applies when a person joins. Later sign-ins change only roles that a mapping
  gave: a lost group takes its role away, and the default role applies when no
  role is left. A role given by hand is never changed or removed.
- **R19.** A mapping never gives owner or admin. The page says so in one line; an
  owner gives admin by hand.

## Acceptance scenarios

1. **Pass** (R1, R3, R4)
   - Given correct values that are not saved
   - When the administrator tests and signs in at the provider
   - Then the console shows the e-mail and domain, and no session, user,
     membership or identity exists that did not before
2. **Wrong secret** (R2, R4)
   - Given a wrong client secret
   - When the code is redeemed
   - Then the result is `client_refused` and says to check the ID and the secret
3. **Unverified e-mail** (R2, R4)
   - Given an Entra ID token without `xms_edov`
   - Then the result is `email_unverified` and names the claim to add
4. **Wrong issuer, audience or nonce** (R2)
   - Then the result is `invalid_token` with the failing check, and no person is shown
5. **Other browser** (R2)
   - Given a callback address opened in a browser that did not start the test
   - Then nothing is redeemed and the test cannot be used again
6. **Test and sign-in do not mix** (R3)
   - Given the state of a test
   - When it is sent to the sign-in callback, then it is refused; and the
     state of a sign-in is refused by the test
7. **Stored secret, new directory** (R5)
   - Given a saved connection, another directory in the form and no secret
   - Then the test is refused before any request leaves
8. **Other organization or administrator** (R1)
   - When someone else reads the result, or tests with another organization's
     connection, then the answer is 404 and no stored secret is used
9. **No permission** (R1): a read-only administrator gets 403
10. **Domain** (R7, R20): `example.com` is shown and stored as its GUID, and a token
    of another directory is refused; when the domain moves, the console says so
    and the stored GUID stays
11. **Not one directory** (R8): `common`, a URL, a path or an unknown domain is
    refused and no request leaves for the first three
12. **Expiry** (R9, R10): 29 days left gives one notice; the next sweep gives none
13. **Replaced secret** (R11): the date and the notice level are cleared
14. **Discovery refusals** (R12, R13): another issuer, an http endpoint, a
    private address and a redirect to one are each refused
15. **E-mail of an existing account** (R14): a sign-in whose e-mail belongs to an
    account is not linked to it; the person must confirm the link
16. **Certificate rollover** (R15): a second certificate at the same address
    signs people in after the refresh, without an approval
17. **Not a rollover** (R15 to R17): another entity ID, another sign-in host, a
    redirect to another host, all certificates new, or an empty document: nothing
    is applied, sign-in keeps working, and the first four ask an owner
18. **Mapped group** (R18): a newcomer in the group gets its role; leaving the
    group takes it away and leaves the default role; a role given by hand stays
19. **Mapping to owner or admin** (R19): refused, for an owner too

## Permissions and isolation

- Who may do it: a platform administrator with `platform.tenants.sso.write`.
  Creating or changing a connection keeps its step-up and the owner's approval.
- Another organization: 404. Every read and write is by organization, and a test
  record also belongs to the administrator who started it.
- What could be abused, and what stops it:
  - Reaching internal services through an issuer, domain or metadata address:
    https only, the outbound guard checks the address and each redirect, a domain
    is placed only in a fixed Microsoft address after a strict format check.
  - Taking a stored secret by moving the connection: R5.
  - Signing a victim in, or taking over an account, through a test: R3, single
    use state bound to one browser, and separate state for tests and sign-ins.
  - Taking over an account by its e-mail: linking stays an act the person
    confirms; none of this links accounts by itself.
- Audit: `organization.idp_test`, and the existing events for changes. Refreshes
  record the certificate fingerprints that came and went.

## Data

- A: none. Test records live 10 minutes (results 30) in Redis, or in process on a
  single replica; the secret in a record is encrypted.
- C: two nullable columns on `tenant_identity_providers` (day, last notice).
- E: nullable columns on `saml_providers`.
- F: a mapping table by organization, and a mark on roles that a mapping gave.
- Existing connections keep working unchanged. A handful of rows per organization.

## Interface

- `POST /api/v1/admin/tenants/{tenantId}/sso/identity-provider-tests` and
  `GET .../identity-provider-tests/{test_id}`.
- Public, on the app's address: `POST /api/v1/auth/sso-test/{provider}` and
  `GET /api/v1/auth/sso-test/{provider}/callback`.
- The console opens a small window on the app's address; the redirect address
  registered at the provider is the one sign-in uses.
- Wording: "Test sign-in", "Signed in as ana@example.com", "The client ID or the
  secret is wrong. Copy both again."
- Testing is offered, never required to save.

## Out of scope

- One provider for several organizations; set-up by the organization's owner.
- SCIM, its tokens and its group mapping.
- Signing in without a client secret (`private_key_jwt`).
- Keeping the provider's refresh tokens: sign-in does not use them.

## Open questions

| Question | Answer |
|---|---|
| E: may certificates at an approved address change without a new approval? | Yes, under the conditions of R15 |
| F: when is the role set? | When joining; later only roles a mapping gave (R18) |
| F: may a mapping give admin? | No (R19) |

## Tests

| Requirement | Test |
|---|---|
| R1, R3, R4 | `internal/app/auth` `TestSSOTest_PassesWithoutSigningIn`; permission: `routes` `TestAdminPermissions*` tables |
| R2, R4 | `TestSSOTest_Refusals`, `TestSSOTest_ProviderRefused`, `TestSSOTest_OtherBrowser`, `TestSSOTest_StatesDoNotMix`, `TestSSOTest_StartRulesAndToken` |
| R5 | `TestSSOTest_StoredSecret`, `TestSSOTest_OnlyRequesterInOrganization` |
| R6 | `TestSSOTest_RecordsHoldNoClearSecret`, `handler` `TestSSOTestHandler_*` |
| R7, R8, R20 | `internal/app/auth` `TestEntraDirectory_*`; `handler` `TestSSODirectoryHandler`; console `entra-directory-field.test.tsx` |
| R9 to R11 | `internal/app/auth` `TestSecretExpiry_*`; `internal/infra/postgres` `TestSecretExpiryStore_DB` |
| R12 to R19 | with their pull requests |
