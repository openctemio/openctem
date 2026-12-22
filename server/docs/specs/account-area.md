# Account area

- Status: Draft
- Design: none

## Problem

The account area (Profile, Security, Preferences, Organizations) is four nearly
empty pages. Content stands far from its label and its button, so the eye
travels most of the screen width for each row. Security never says whether the
account is safe or what to do first. Seven identical "Chrome on Linux" rows
hide an unknown device. Nothing says whose account it is, and name and sign-in
are shown twice. It is solved when a person sees at once whether the account is
protected, can find and change any item in one move, and can tell one device
from another.

## Requirements

- **R1.** One pattern: groups of rows in one bordered card. A row is an optional
  icon, a name, one line of detail and an action. The existing settings row is
  extended for this; there is no second row component. The heading of a group
  stands above its card, never inside it, on every page; the rail's Sign out and
  the phone tab row follow the same items as the pages.
- **R2.** From 768 px a rail (224 px) shows the avatar, name and address, the
  four pages and Sign out; the content is at most 656 px wide. Below 768 px the
  pages are one swipeable row and Sign out is in the header.
- **R3.** No page descriptions. A row has a detail line only when it says
  something its name does not.
- **R4.** Security, two-factor off: the first block is the call to turn it on and
  holds the only filled button of the page; the rail shows a dot with an
  accessible text. On: a plain row with the number of backup codes; three or
  fewer keeps the low-codes warning. Required by an organization: the block says
  so, and until when if there is a deadline.
- **R5.** Devices: this device first ("Active now"), then the others grouped by
  browser, system and IP address. A group row says when it was last used; the
  group that is this very device reads "N other sessions". A group of more than
  one session opens to its single sessions, each with Sign out. Unknown devices are never merged. "Sign out other devices"
  keeps its confirmation and the API key choice.
- **R6.** Profile: rows are read first. Edit opens the field in its row with Save
  and Cancel. Enter saves, Escape cancels, and focus returns to the Edit button.
  An error stays under the field. There is no page-wide save bar and no created
  or updated dates. Name and phone stay editable for an account of an identity
  provider: the server keeps the edit and a sign-in never overwrites it.
- **R7.** Preferences apply at once and say Saved. On an error the old value
  returns with the reason. Theme is a radio group of three pictures. Language
  reloads the page as today.
- **R8.** Organizations: invitations first and only when there are any; then the
  memberships with role and access end date, each with Open and Leave. Leave uses
  `POST /api/v1/me/memberships/{id}/leave` with step-up, and says why when it is
  refused (the last owner). The line about invitations is one short sentence at
  the end.
- **R9.** Delete account stands on Profile, last, as one row in a card of its
  own: name, one line, an outlined red Delete button. The long text is in the
  confirmation dialog. The flow is unchanged.
- **R10.** The pages stay reachable without an organization and when an
  organization's sign-in rule is not met.
- **R11.** Same tokens, control heights, focus ring and touch sizes as the rest of
  the console. English and Vietnamese. One name for the feature: "two-factor
  authentication" (Vietnamese "xác thực hai lớp"), and the codes are "backup
codes" ("mã dự phòng") in every text of the area, buttons and dialogs too.

## Acceptance scenarios

1. **Two-factor off** (R4): Given an account with a password and no two-factor,
   When Security opens, Then the first block calls to turn it on with the only
   filled button, and the rail shows a dot named for screen readers.
2. **Two-factor on** (R4): Then a plain row says "on" with the number of backup
   codes left; with three or fewer the warning shows.
3. **Required with a deadline** (R4): Then the block names who requires it and the
   date.
4. **Only Google, no password** (R1): Then the sign-in group shows Google with its
   last use and no password row; its unlink is allowed only when the API says so.
5. **Seven sessions of one device** (R5): Then one group row "7 other sessions" (this device's own group) that
   opens to seven rows, each with Sign out.
6. **Unknown device** (R5): Two sessions with no readable browser are two rows.
7. **No other device** (R5): Then only "This device" shows and no Sign out other
   devices button.
8. **Edit a name** (R6): Edit opens the field with focus; Enter saves; Escape
   cancels and focus returns to Edit; a failed save keeps the field open with the
   error under it.
9. **Identity-provider account** (R6): The name and phone stay editable; the
   server keeps the edit.
10. **No phone** (R6): The phone row says it is not set and offers Add.
11. **Apply at once** (R7): Changing the language saves at once and says Saved; if
    the save fails the old value returns and the reason shows.
12. **Invitations first** (R8): With a pending invitation it stands above the
    memberships; with none, there is no invitations block.
13. **Leave** (R8): Leave asks for confirmation and calls the account route; when
    the API answers that the person is the last owner the reason shows and the
    row stays.
14. **Blocked organization, access ending soon** (R8): A blocked organization
    offers no Open; an ending access date shows on the row.
15. **No organization** (R10): The pages open; Organizations explains how to be
    invited.
16. **Long name and address, keyboard only, screen reader names** (R1, R6, R11):
    long text is cut with its full text available, every control is reachable by
    keyboard and has an accessible name.

## Permissions and isolation

- Who may do it: the signed-in person, on their own account only. Every route is
  the existing self route; nothing new is added.
- Data scope: the person's own profile, sessions and memberships.
- Another organization: not applicable; the account routes read no organization.
- What could be abused: sign-in method changes and leaving an organization keep
  their existing proof and step-up checks.
- Audit: unchanged.

## Data

- Migration: none.
- Existing data: unchanged.
- Size: the session list is one query per person, grouped in the browser.

## Interface

Pages `/account`, `/account/security`, `/account/preferences`,
`/account/organizations`, with the layout of R1 to R3. English wording ships in
the web change together with Vietnamese.

## Out of scope

- Picture upload, change of address and passkeys: the server does not offer them
  to people yet. Each needs its own spec.

## Open questions

| Question | Answer |
|---|---|
| Does the identity row show an address? | No: the API returns the provider and the last use only. |

## Tests

| Requirement | Test |
|---|---|
| R5 | `web/src/features/account/lib/__tests__/group-sessions.test.ts`, `sessions-card.test.tsx` |
| R6 | `web/src/features/shared/components/__tests__/settings-edit-row.test.tsx`, `web/src/app/(account)/account/__tests__/profile-edit.test.tsx` |
| R4 | `web/src/features/account/components/__tests__/two-factor-card.test.tsx` |
| R2 | `web/src/features/account/components/__tests__/account-rail.test.tsx` |
| R7 | `web/src/app/(account)/account/__tests__/preferences-apply.test.tsx` |
| R8 | `web/src/features/account/components/__tests__/organizations-hub.test.tsx`, `memberships-leave.test.tsx` |
