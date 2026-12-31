# Asking before a stricter two-factor rule

- Status: Building
- Design: none

## Problem

An owner turns on "Require for everyone" under Settings › Sign-in and presses
Save. The rule holds at once. Nothing says how many people it stops, who they
are, or that some of them cannot set up a second factor here at all. An owner
who has none is shut out by their own rule at the next click. It is solved when
the owner knows, before saving, whom the rule touches, can open the list of
those people, and can never shut themselves out.

## Requirements

- **R1.** Saving a stricter two-factor rule asks one question first. It says how
  many of the covered people have to set it up, how many are not affected
  because they sign in through the organization's own identity provider, and
  how many cannot set it up here. It also says how many AI connections end, and
  offers to revoke the API keys of the same members. Nothing is stored before
  the answer.
- **R2.** "See the people" opens Members in a new tab, narrowed to the people who
  have to act under the rule being decided on. "Two-factor: not set up" is a
  normal filter of that list, for owners and administrators.
- **R3.** When the people cannot be counted, the question says so and the rule can
  still be saved.
- **R4.** One decision is behind the number, the filter and what sign-in refuses.
  A person has to act when the rule covers them, their membership and account
  are active, and the way they usually sign in would be refused.
- **R5.** A rule that would refuse the session of the person who saves it is
  refused by the API (409 `TWO_FACTOR_SET_UP_YOURS_FIRST`) and nothing is
  stored. The question offers the set-up in place and keeps the change.
- **R6.** Choosing an organization that asks for two-factor in the organization
  switcher opens the set-up page for that organization and then the
  organization. The current organization stays signed in.
- **R7.** A save that is stricter in one place and weaker in another asks one
  question with both parts.

### How a person is judged

| The account | Counts as |
|---|---|
| Has a password or a social sign-in | its own second factor: on, or has to act |
| Signs in at the organization's own identity provider | not affected; has to act when the provider has to confirm a second factor and the last sign-in did not |
| Signs in only at another organization's provider | set up when a trust between the organizations accepts its proof, else has to act and cannot do it here |
| Any of these while the organization requires single sign-on | by its last sign-in at the organization's own provider, since a password does not open the organization |

Service accounts, pending invitations, disabled and expired memberships and
suspended accounts are not counted.

## Acceptance scenarios

1. **Numbers** (R1, R4)
   - Given active members with a password, a social sign-in, the organization's
     provider and another organization's provider, some with a second factor
   - When the owner asks what the rule for everyone would do
   - Then set up, not affected and has to act add up to the covered people, and
     "cannot" is a part of has to act
2. **Only administrators** (R1)
   - Given the rule for owners and administrators
   - Then only owners, administrators and members with a privileged role are counted
3. **The list is the number** (R2, R4)
   - When the owner opens "See the people"
   - Then the list has exactly the people counted, and sign-in refuses exactly
     these people once the rule is on
4. **Nobody has to act** (R1)
   - Then the question says that everybody already has it
5. **The count fails** (R3)
   - Then the question says so, and Require still saves
6. **The owner has none** (R5)
   - When the owner saves a rule that covers them
   - Then the API answers 409, the settings are unchanged, and after the set-up
     the same press saves and the owner keeps access
7. **A later, unrelated save** (R5)
   - Given a rule that already refuses the owner's session
   - When the owner changes another setting
   - Then it is saved
8. **Switching** (R6)
   - Given a person in organization A who belongs to B, and B asks for two-factor
   - When they choose B
   - Then the set-up page of B opens, and Back returns to A, still signed in
9. **Both directions** (R7)
   - Given the rule turned on and the IP allowlist emptied in one save
   - Then one question lists the stricter part with its numbers and the weaker part

## Permissions and isolation

- Who may do it: the numbers and the rule, owners only; the filter in Members,
  owners and administrators. Everybody else gets 403 for the filter, never an
  unfiltered list.
- Data scope: none. The Members list is not narrowed by assets.
- Another organization: the organization comes from the credential for the
  numbers and is checked against the membership for the list (404). A trust with
  another organization is read only to judge a person of this organization.
- What could be abused, and what stops it: a list of accounts without a second
  factor helps an attacker choose a target, so only those who can already read
  each member's two-factor state get it. The refusal in R5 is made by the
  API, not only by the page. When the owner's own session cannot be judged, the
  rule is not saved.
- Audit: unchanged. The rule and what it ended are recorded when it is saved.

## Data

- Migration: none.
- Existing data: unchanged.
- Size: the numbers and the filter read each active member of one organization
  once, in one statement. Measured with 10,000 members, see the pull request.

## Interface

- `GET /api/v1/organization/settings/security/two-factor-impact` answers
  `people` with `covered`, `set_up`, `by_provider`, `to_do`, `cannot` and
  `you_to_do`. It is left out by a server without two-factor sign-in.
- `GET /api/v1/tenants/{tenant}/members` takes `two_factor=to_do`, with
  `rule=everyone` (default) or `rule=admins`, and
  `sso_require_mfa_evidence=true|false` (default: the stored value).
- `PATCH /api/v1/tenants/{tenant}/settings/security` answers 409
  `TWO_FACTOR_SET_UP_YOURS_FIRST`.
- Wording: "Require two-factor for everyone?", "Require two-factor for owners and
  administrators?", "Change the sign-in rules?", "Have to set it up", "Nothing
  changes", "Cannot set it up here", "Everybody it covers already has it.",
  "Could not count the people. Saving still works.", "You have no second factor
  yet. Set yours up first."

## Out of scope

- A day from which the rule holds, and reminders before it.
- Numbers for the other sign-in rules (email domains, IP allowlist, single
  sign-on exceptions).

## Open questions

None.

## Tests

| Requirement | Test |
|---|---|
| R1 | `web/src/features/organization/components/__tests__/sign-in-settings.test.tsx` (a stricter two-factor rule); `internal/infra/http/routes/two_factor_impact_authz_db_test.go` |
| R2 | `tests/unit/members_user_ids_filter_test.go` `TestListMembers_TwoFactorFilter`; `web/src/app/(dashboard)/settings/members/__tests__/members-tabs.test.tsx` |
| R3 | `sign-in-settings.test.tsx` |
| R4 | `internal/app/auth/two_factor_people_db_test.go` `TestTwoFactorPeople_CountListAndEntryAgree`, `_RequiredSingleSignOn`, `_NoSessionLeft`, `_FilterNeverUnfiltered` |
| R5 | `two_factor_people_db_test.go` `TestStricterTwoFactor_OwnersOwnFirst`; `sign-in-settings.test.tsx` |
| R6 | `web/src/components/layout/__tests__/team-switcher.test.tsx` |
| R7 | `sign-in-settings.test.tsx` |
