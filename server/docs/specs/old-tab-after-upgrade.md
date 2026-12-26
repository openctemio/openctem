# Tabs left open during an upgrade recover by themselves

- Status: Draft
- Design: none

## Problem

A browser tab that stays open while the server is upgraded still runs the old
web app. Its next server action has an identifier the new server does not know,
and script or style files it has not loaded yet are gone. Today the person gets
an error page: signing in from such a tab fails, and so does opening the command
menu or a dialog for the first time. A guard for the first case exists, but it
waits for status 404 while the framework answers 409, so it never acts. It is
solved when such a tab moves to the new version by itself, and nobody loses
typed text to it.

## Requirements

- **R1.** An answer that carries the framework's "unknown action" header counts
  as an old tab, whatever its error status. So does the error the framework
  throws for it, also when it reaches an error page.
- **R2.** A script or style file that fails to load counts as an old tab, but
  only when the server can be reached. Without a connection the page never
  reloads by itself. The failure stays inside the part that needed the file: the
  page around it and what was typed remain, and a notice says what to do.
- **R3.** On the sign-in page the tab reloads once at once. The email address
  and the address to return to are kept. One line says that the product was
  updated and to sign in again. The password is never written to storage or to
  an address.
- **R4.** On any other page without unsaved input the tab says that the product
  was updated and reloads once. After a refused action the reloaded page says
  that the last action was not carried out.
- **R5.** With unsaved input the page never reloads by itself. It stays as it
  is, with the typed text readable, and a lasting notice offers Reload. Search
  boxes do not count as unsaved input. When it cannot be told whether input was
  saved, it counts as unsaved.
- **R6.** There is at most one automatic reload per tab and running version. If
  the same version fails again, a refused action ends as any failed action and a
  missing file as in R2, each with a way to reload. This also holds when the
  browser refuses session storage.
- **R7.** Only for an action refused as unknown does the notice say that the
  last action was not carried out: the server refused it before running it. For
  a missing file the notice says nothing about what was saved.
- **R8.** While a reload is under way the page shows no error page and sends no
  error report for the refused action.
- **R9.** Signing out uses `POST /api/auth/logout` of the web app, and
  `POST /api/v1/admin/auth/logout` in the console: addresses that every release
  keeps, with the CSRF check of every other write. The refresh token ends the
  session, so an expired access token does not matter. Signing out twice is fine.
- **R10.** The web server got the sign-out: this browser is signed out. It asks
  the API up to three times within about five seconds, then clears the session
  cookies either way. When the API did not confirm the end of the session, the
  sign-in page says so and says how to end it, and the server log has one line
  with the outcomes, without tokens. Only a success or a 401 confirms it; any
  other answer does not. When the person was on the way to another page
  (an invitation, registering), the sign-in page comes first and returns there.
- **R11.** The sign-out did not reach the web server: the session cookies cannot
  be cleared by the page. It says "You are still signed in" and offers "Try
  again", which sends the sign-out again. A refused CSRF token is fetched anew
  once per try. Unsaved input adds no second question. The menu with Sign out
  comes with the page, so it opens also when the server cannot be reached.

## Acceptance scenarios

1. **Real framework answer** (R1)
   - Given the installed framework answers an action it does not know
   - Then the guard recognises that answer and the error thrown for it.
2. **Sign-in** (R3, R8)
   - Given an old tab on `/login?redirect=/findings` with an email and a password
   - When the person signs in
   - Then the page reloads once, the address is unchanged, the email is filled
     in, the password is empty and stored nowhere, and the line shows.
3. **Page without input** (R4, R7): the tab reloads once and says why; after a
   refused action the reloaded page names it.
4. **Form with input** (R5, R7)
   - Given typed text, also text typed in an earlier step of an open dialog
   - When an action is refused as unknown
   - Then nothing reloads, the text is still there, and the notice says that the
     action was not carried out and offers Reload.
5. **Missing file with input** (R2, R5, R7): the text stays; the notice does not
   say whether anything was saved.
6. **No connection** (R2): a file fails and the server does not answer; no
   automatic reload, and the page stays.
7. **No loop** (R6): the same version fails again after its reload; no second
   reload. A later version may reload once. Without session storage, a page that
   was itself loaded by a reload does not reload again.
8. **Ordinary failures** (R1): a plain 404 or 409 and an ordinary error change
   nothing.
9. **Signing out** (R9)
   - Given a tab left open during an upgrade
   - When the person signs out
   - Then the old cookies no longer open anything on the API, and the sign-in page
     shows.
10. **Signing out while the API is down** (R10)
    - Then the sign-in page shows and says that the server could not confirm it;
      a new tab in the same browser shows the sign-in page. The API answers 503
      when it could not end the session.
11. **Signing out while the web server is down** (R11)
    - Then the page says "You are still signed in", which is true for a new tab as
      well; "Try again" signs out once the server is back.
12. **Old CSRF token** (R11): the page gets a fresh one and the sign-out succeeds.
13. **Cross-site** (R9): a request from another site, or without the token pair, is
    refused and ends nothing. There is no `GET`.

## Permissions and isolation

No permission changes. No organization data is stored or sent. A sign-out ends
only the caller's own session.

## Data

Session storage of the tab only: the version that already reloaded, and, on the
sign-in page, the email address, removed as soon as it is read.

## Interface

A toast in English and Vietnamese, a line on the sign-in page, the existing error
pages, and the sign-out question, which stays open when the browser is still signed
in. To learn whether the server answers, the page sends one `HEAD` request for a
public file, only after a file failed to load.

## Out of scope

Noticing a new version before something fails, and keeping the files of the
previous release available. A tab that still runs a version without this change
is not helped by it: the change works from the next upgrade on.

## Open questions

None.

## Tests

| Scenario                        | Test                                                                                                                                       |
| ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| 1, 3, 4, 5, 6, 7, 8             | `web/src/lib/__tests__/deployment-skew.test.ts`                                                                                            |
| 4 (unsaved input)               | `web/src/lib/__tests__/unsaved-input.test.ts`                                                                                              |
| 2                               | `web/src/features/auth/components/login-form-old-tab.test.tsx`                                                                             |
| 9, 10, 11, 12 (page)            | `web/src/components/__tests__/sign-out.test.tsx`                                                                                           |
| 9, 10, 13 (route)               | `web/src/app/api/auth/logout/route.test.ts`                                                                                                |
| 9, 10, 11, 12 (console)         | `web/console/src/features/admin-console/__tests__/console-sign-out.test.tsx`, `admin-proxy.test.ts`, `console-account-menu-phone.test.tsx` |
| 10 (API)                        | `server/tests/unit/auth_logout_handler_test.go`, `server/internal/infra/http/handler/admin_console_logout_test.go`                         |
| 5 (every part loaded on demand) | `web/src/lib/__tests__/load-part-guard.test.ts`                                                                                            |
