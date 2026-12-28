# A page whose files got lost says so or repairs itself

- Status: Draft
- Design: none

## Problem

A page of the web app is about 60 script files. When one of them is lost on a bad
line, the page stays on "Loading..." for ever and says nothing. Of the 60 files of
the Scans page, 56 do that, one leaves a blank page and three do no harm. The
person can only guess that a reload helps. It is solved when every page ends as a
working page or as a message with a Reload button.

[Tabs left open during an upgrade](old-tab-after-upgrade.md) covers files that a
page asks for later, while somebody works in it. This covers the first load, and
files that never answer.

## Requirements

- **R1.** When a script or style file of the first load fails, the page fetches it
  again, twice at most, and goes on as if nothing happened when it arrives. A part
  that the bundler adds while the page runs carries no nonce (R9): the bundler tries
  it once more, the page's own script only watches it.
- **R2.** A file that sends nothing for 5 seconds counts as late. It is fetched
  again while the first request may still answer. A part the bundler added is not: it
  counts as lost when nothing arrived for 10 seconds.
- **R3.** When the file stays lost, the page reloads once by itself. It remembers
  this for the page and the version in the tab's session storage, so it never
  reloads in a circle. Without session storage, without a connection, or once
  something was typed, it does not reload.
- **R4.** When it may not reload, the page shows "This page did not load
  completely." with a Reload button, in the person's language. That is at most about
  15 seconds after the last file arrived.
- **R5.** The message needs no file: it shows also when the framework, the
  dictionary or the style file is what is missing.
- **R6.** While files still arrive, however slowly, there is no message and no
  reload. A message that turns out too early goes away when the page starts.
- **R7.** Once the page has started it never reloads by this rule. Started means: the
  app runs and the page is on screen, not a whole-page placeholder in its place
  (`data-page-loading`). A file asked for
  later that stays lost brings the notice of a missing part, and the rest of the page
  stays.
- **R8.** After an upgrade the old files are gone. The reload lands on the new
  version, whose own files count anew.
- **R9.** The content security policy stays as it is, and what it refused stays
  refused. The script in the page carries the request's nonce, and it fetches and
  runs a file only when all of this holds:
  - the address, after normalisation, is on the page's own origin and its path starts
    with `/_next/static/`, with no encoded dot, slash, backslash or percent sign;
  - the script tag carries the same nonce (style files need none). Without it a file
    of this app is only watched; a file from elsewhere is not even watched, so it
    causes no reload and no message;
  - the answer is no redirect, and its type is JavaScript (CSS for a style file).

## Acceptance scenarios

1. **One lost file** (R1): a file fails once; the page works and did not reload.
2. **A file that is gone** (R3, R4): each file of the Scans page, of the sign-in page
   and of one console page is refused every time. Each ends as a working page or as
   the message, after at most one reload.
3. **A file that never answers** (R2, R4): the same for files that send nothing.
4. **Slow line** (R6): files arrive slowly, one after another, for longer than 15
   seconds; the page works, without a message and without a reload.
5. **No circle** (R3): the same page in the same version fails again after its
   reload; the message shows. Without session storage the message shows at once.
6. **Typed text** (R3): on the sign-in page something is typed before a file is found
   lost; no reload, the text stays and the message shows.
7. **Upgrade** (R8): the page's files are gone and the reload serves the new version;
   it works, and a later loss there may reload once again.
8. **Later file** (R7): a file asked for after the start never answers; no reload, the
   page stays and the notice shows.
9. **A script tag put into the page** (R9): without the nonce it is refused by the
   policy, and it is neither fetched nor run, whatever its address is. It causes no
   reload and no message either: the browser says that the policy refused it, and
   refused is not lost. A policy that only reports refuses nothing and changes
   nothing here.

## Permissions and isolation

No permission changes. Nothing about the person or the organization is stored or sent.

## Data

Session storage of the tab: the version and the path that already reloaded.

## Interface

One message in English and Vietnamese, drawn over the page that did not start. The
extra requests are only for files that are late or lost.

## Out of scope

Files of the previous release staying available, and API answers that are late.

## Tests

| Scenario            | Test                                             |
| ------------------- | ------------------------------------------------ |
| 1, 3, 4, 5, 6, 8, 9 | `web/src/lib/__tests__/page-files-guard.test.ts` |
| 1 to 9              | `web/e2e/specs/lost-page-files.spec.ts`          |
| 2 (console)         | `web/console/e2e/specs/lost-page-files.spec.ts`  |
