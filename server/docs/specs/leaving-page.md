# A page before the browser goes to an address an organization entered

- Status: Building
- Design: [sso-authentication.md](../architecture/sso-authentication.md)

## Problem

The sign-in page sends the browser on to the organization's provider at once.
While a platform administrator checks every address, that is fine. When an
organization enters the address itself, a link on the installation's own address
could lead people to any page that looks like a sign-in page.

This part adds the page and the decision. No connection is marked as entered by an
organization yet, so nobody sees the page and nothing changes for the connections
in use. Solved when a person sees who chose the sign-in page, and where it is,
before the first visit.

## Requirements

- **R1.** Before a browser goes to an address an organization entered, OpenCTEM shows
  the full host and a Continue button, and says that an organization chose the page.
- **R2.** Connections a platform administrator set up go on at once, as today.
- **R3.** `https://login.microsoftonline.com` and `https://accounts.google.com` go on at once.
  The host must be equal; an address that only contains or ends with it does not count.
- **R4.** When the server cannot tell who entered the address, it shows the page.
- **R5.** No link can skip the page. Continue is a request of our own page; a request
  from another site is refused.
- **R6.** The page is skipped in a browser that signed in successfully through the
  same connection at the same address after the page was shown there. This is kept for 90 days in a signed
  cookie that scripts cannot read.
- **R7.** Showing the page, or starting and not finishing, does not count. A changed
  address, client, entity or certificate shows the page again, also when the change happens during a sign-in.
- **R8.** A first visit never learns an organization's display name, neither in the answer
  nor on the page. The page shows the short name exactly as the person typed it or the link
  held it, and only when it is that connection's organization; otherwise it says "An
  organization". The display name appears only in a browser that has completed a sign-in to
  that organization (the proof of R6). An unknown short name, and an unknown or switched-off
  connection, answer as everywhere else.
- **R9.** An address whose host is not plain ASCII starts no sign-in.
- **R10.** Signing in again to confirm an action, and returning from an invitation, keep
  working through the page. Back returns a person who came from an invitation to it.
- **R11.** An organization's name cannot change the order of the words around it: on the
  page it stands apart, without direction controls. A name saved from now on, for a new
  organization or a rename, may not hold characters nobody sees (direction controls,
  zero-width characters, line breaks, soft hyphens, fillers, variation selectors), nor only
  such characters and spaces. Joiners are allowed between two letters of a script that needs
  them and between two emoji, a variation selector directly behind an emoji or a Mongolian
  letter. Existing names stay as they are, and never stop another change to the organization.
- **R12.** Without a server secret nothing is kept, so the page is shown every time.

## Acceptance scenarios

1. **First visit** (R1)
   - Given a connection the organization entered at `login.example.com`
   - When a person presses its button
   - Then the page shows the short name they came with and `login.example.com`, the display
     name is nowhere in the answer, and the browser has not contacted that host
2. **Second visit** (R6)
   - Given the person continued and signed in
   - When they sign in again within 90 days
   - Then the browser goes on at once
3. **A copied link** (R5)
   - Given a link to the start of the sign-in with any query
   - When a person who has not been there opens it
   - Then they see the page
4. **The address changes** (R7)
   - Given a browser that skips the page
   - When the organization changes the address
   - Then the page is shown again
5. **Changed during the sign-in** (R7)
   - Given a person who continued to address A
   - When the connection moves to address B before they return
   - Then nothing is kept for B

6. **A name in a link** (R8)
   - Given a connection of one organization
   - When a link starts its sign-in with another organization's short name, or an unknown one
   - Then both show the same page without a name

## Permissions and isolation

- Who may do it: anyone who starts a sign-in. No session is needed.
- Another organization: the cookie is bound to the organization, the connection and
  the address; it skips nothing else.
- What could be abused, and what stops it:
  - A link that leads to a copied sign-in page: R1, R3, R5.
  - Planting the cookie: it is signed, bound to one address, and set only in the answer to a completed sign-in.
  - Reading organization names: R8. A stranger sees only what they brought. That a
    connection belongs to a short name is already answered by the public list of an
    organization's sign-in buttons.
  - Putting a trusted name on another organization's sign-in page: the server gives a
    short name back only when it is the connection's own.
- Audit: none; the sign-in itself is recorded as today.

## Data

No migration. Two cookies: `sso_leaving` (10 minutes, one attempt) and `sso_left`
(90 days, at most 8 addresses). An entry of `sso_left` holds two signatures: one for the
connection, which skips the page, and one for the organization, which only shows its display
name after the address changed. An older server ignores both cookies.

## Interface

- `GET /auth/sso/{provider}/authorize` takes `confirmed=true` and the header
  `X-Sso-Left`. It answers `{"leave":{"host","organization"}}` instead of an address
  when the page is needed, and starts nothing. `organization` is missing when R8 gives no name.
- `POST /auth/saml/{connection}/login` with `{"confirmed":bool}` answers the same `leave`, or
  `{"url"}`. The existing `GET` sends the browser to `/leave` when the page is needed. Both
  take `org`, the short name as typed.
- Page `/leave`: "You are leaving OpenCTEM", "{organization} chose this sign-in page.
  OpenCTEM does not run it." (or "An organization chose this sign-in page. ..."), the address, "Enter your password there only if this is
  where you normally sign in for work.", "Continue to {host}".

## Out of scope

- Marking a connection as entered by an organization, and its settings.
- Linking a provider under Account > Security. It starts with a typed proof on our own page, not
  from a link; the settings that let an organization enter an address add the host there.

## Open questions

None.

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R4, R9 | `internal/app/auth`: `TestOwnerProvider_LeavingPage` |
| R3 | `internal/app/auth`: `TestLeavingPage_OnlyTwoHostsAreExempt` |
| R6, R7 | `internal/app/auth`: `TestLeavingPage_SkippedOnlyAfterSuccessAtSameHost`, `TestLeavingPage_CookieIsBoundAndBounded` |
| R5, R8, R10 | `internal/infra/http/handler`: `TestSAMLLeavingPage_*`; `internal/app/auth`: `TestAuthorize_LeavingPageStartsNothing` |
| R8 | `internal/app/auth`: `TestLeavingPage_FirstVisitNeverShowsTheDisplayName`; `internal/infra/http/handler`: `TestSAMLLeavingPage_FirstVisitNamesNobody` |
| R1, R8, R10, R11 | `web`: `leaving-page.test.tsx` |
| R11 | `pkg/domain/tenant`: `TestOrganizationName_RefusesCharactersNobodySees`, `TestOrganizationName_ExistingNameStays`, `TestPersonalOrgName_HasNoHiddenCharacters`; `tests/unit`: `TestTenantSvc_UpdateTenant_OldNameDoesNotStopOtherChanges` |
| R12 | `internal/app/auth`: `TestLeavingKey_NoneWithoutASecret`, `TestLeavingPage_CookieIsBoundAndBounded` |
