# Name the organization's sign-in the same way everywhere

- Status: Building
- Design: none. Today's behaviour:
  [sso-authentication.md](../architecture/sso-authentication.md)

## Problem

- The button of an organization's identity provider shows the name an
  administrator typed, with a key as its icon. People look for "Microsoft".
- That name is in the public answer of `GET /api/v1/auth/sso/providers?org=`.
  It often contains the organization's name, so whoever tries short names can
  read it.
- A person who follows their organization's link gets the password form first and
  their organization's button last.
- In the admin console, a provider that waits for an owner's approval reads "Not
  set up". The administrator sets it up again, and has no link to send to the
  owner.

Solved when each button says the provider's own name with its icon, no
organization's name reaches a person who has not signed in, and a provider that
waits says so.

## Requirements

- **R1.** The sign-in page names the providers "Microsoft", "Google" and "Okta",
  with the Microsoft and Google icons, and a SAML connection "your organization".
  It never shows the name an administrator typed.
- **R2.** The public list of an organization's providers carries only these
  names. A SAML connection has an empty name, as before. The names an
  administrator typed stay where a signed-in member or an administrator reads
  them.
- **R3.** With `?org=` and at least one provider, the organization's buttons come
  first, then "Or use your email" with the password form, then "Not this
  organization", which opens the ordinary page and keeps the page to return to.
  The title stays "Sign in": the page never names the organization.
- **R4.** With `?org=` and no provider, the page is the ordinary one. An unknown
  organization and one without single sign-on look the same.
- **R5.** While a sensitive action is confirmed (`reauth=1`), "Not this
  organization" is not offered.
- **R6.** In the admin console, a provider with a pending change reads "Waiting
  for an owner's approval", never "Not set up". The notice above offers "Copy
  approval link": the page where an owner decides. The link approves nothing by
  itself.

## Not in this spec

A way to name the organization on the sign-in page, and to look up an
organization by its short name.

## Tests

| Requirement | Test |
|---|---|
| R1, R3, R4, R5 | `web/src/features/auth/components/login-form-organization.test.tsx` |
| R2 | `TestSSOProviders_PublicListCarriesNoTypedName` |
| R6 | `web/console/src/features/sso-setup/__tests__/sso-pending-approval.test.tsx` |

## Risks

- An older web app in front of a newer server shows the new names: its button
  text comes from the same field. A newer web app in front of an older server
  ignores the field.
- An organization that relied on its own button text no longer sees it.
