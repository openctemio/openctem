# Each browser tab keeps its own organization

- Status: Building (step 1 below; every later step gets its requirements here before it is built)
- Design: [session-refresh.md](../architecture/session-refresh.md) and `web/docs/organization-switch.md`

## Problem

A browser has one session and one open organization, but a person has several
tabs, and sometimes several people use one browser. A page can therefore be
older than the session its requests are sent with. It is solved when a request
runs only in the organization its page was loaded for, and when one tab never
disturbs another one or another person.

## What changed since the study

- A page already states its organization on every API call and the web server
  refuses a difference (`409 ORGANIZATION_MISMATCH`). A read that fails for this
  reason no longer says "Not saved".
- Signing out has one place for every button and one address, which also works
  from a tab opened before an upgrade ([old-tab-after-upgrade.md](old-tab-after-upgrade.md)).
  Other tabs are told from there.
- The web server shares a renewal only within one browser.
- The unused session length of the organization settings is gone already.
- The person's own pages are a separate area without an organization
  ([account-area.md](account-area.md)). They stay reachable whatever an
  organization requires.
- Who may use AI is decided per organization ([ai-access-list.md](ai-access-list.md)),
  and the assistant reads with the session of the page that asks. Both follow
  the organization of the page; they need no rule of their own.
- Connected AI applications hold a credential of their own for one organization.
  Nothing here changes for them.

## Requirements

**Step 1: small repairs**

- **R1.** When a person switches organization, only requests that still carry
  the refresh token of that switch wait. Nobody else's session is affected.
- **R2.** Signing out in one tab, or a session that ends there, closes the other
  tabs of that browser within 2 seconds: their data leaves the screen and the
  sign-in page opens. Pages that need no session stay. The 2 seconds hold for a
  tab that is running. A tab the browser has put to sleep, or a page restored
  with the Back button, looks when it is shown again, before its old data can be
  used. After a sign-out no text kept in the browser stays. When the session ended
  by itself, the other tabs leave the drafts that carry their person.
- **R3.** After a switch, in the tab that switched and in the others, the role
  shown is the one in the organization shown. A role changed meanwhile is
  followed at the next renewal, and a write with the old one is refused or sent
  again with the new rights, as before.
- **R4.** A read that is refused because the organizations differ never says
  that something was not saved.

## Acceptance scenarios

1. **Two people on one web server** (R1): Ann switches; in the same second Bob's
   access token has expired; his upload renews and succeeds. A request of Ann
   that still carries the replaced refresh token does not present it.
2. **Three tabs** (R2): Ann signs out in one; the other two show the sign-in page
   without her data. A tab on the sign-in page or a legal page stays as it is.
3. **Sleeping tab** (R2): Ann's tab sleeps while she signs out in another one and
   Bob signs in. When the tab is shown, or its page is restored with the Back
   button, Ann's data and drafts are gone and the sign-in page opens. Bob stays
   signed in. The same for the page Ann signed out from.
4. **Session ran out** (R2): Ann's session ends by itself in one tab. The others
   open the sign-in page, say why and come back to their page. They delete none of
   her own drafts.
5. **Failed sign-out** (R2): the sign-out does not reach the server; no other tab
   changes.
6. **Owner in A, viewer in B** (R3): after the switch to B owner buttons are gone
   at once, in both tabs. Back in A they are there.
7. **Role lowered while a form is open** (R3): the save is refused or sent again
   with the new rights and the buttons follow.
8. **Refused read** (R4): no "Not saved".

## Permissions and isolation

- Who may do it: no permission changes.
- Another organization: nothing changes on the API. The organization comes from
  the access token, and membership is checked on every request.
- What could be abused, and what stops it: the note that a session ended lives in
  the browser's own storage and holds a random number, whether it was a sign-out and
  a known reason, no token and no person. It can close a page, not open one, and only pages of the same
  origin can write it. The role in the browser only chooses what is shown.
- Audit: unchanged.

## Data

- Migration: none. Nothing stored on the server changes.

## Interface

- No new address and no new page. The answer to a switch also carries who is
  signed in, the role and when the session runs out, as the renewal does.
- No setting.

## Upgrade

- A tab from before the upgrade does not know the note: it keeps its page until
  its next request, as before. After one reload it has the new behaviour.
- Going back one version needs nothing.

## Out of scope

- Later steps, each with its own requirements first, among them: a switch loads a
  new page and asks before input is lost; access to several organizations at the
  same time; the organization in the address of the page.
- Several people signed in at the same time in one browser: use browser profiles.

## Open questions

| Question                                 | Answer                                                            |
| ---------------------------------------- | ----------------------------------------------------------------- |
| What does another tab do after a switch? | It keeps its page and asks (later step).                          |
| What does leaving one organization end?  | Only that one, when the person has another way in (later step).   |
| How long is a former short name kept?    | Until the organization is deleted, and 90 days more (later step). |

## Tests

| Requirement | Test                                                                                                                                                                                                                                                                                                                               |
| ----------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| R1          | `web/src/app/api/v1/__tests__/page-organization.test.ts`: "one person's switch does not hold back another person's renewal", "a request that still carries the token of the switch does not present it again"                                                                                                                      |
| R2          | `web/src/lib/__tests__/session-end.test.ts`; two real tabs: `web/e2e/specs/56-organization-switch.spec.ts` "signing out in one tab closes the other"                                                                                                                                                                               |
| R3          | `web/src/lib/permissions/__tests__/role-of-organization.test.tsx`; `web/src/context/__tests__/tenant-provider-epoch.test.tsx`: "a switch brings the role of the new organization, here and in the other tabs"; `web/src/app/api/auth/switch-team/route.test.ts`: "answers with the session of the new organization, never a token" |
| R4          | `web/src/lib/api/__tests__/client-page-organization.test.ts`: "a read that stays refused never says that something was not saved"                                                                                                                                                                                                  |
