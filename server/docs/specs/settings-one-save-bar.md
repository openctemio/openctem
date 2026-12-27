# One save bar per settings page

- Status: Building
- Design: none

## Problem

Settings > AI has a save bar per section, up to two at once, and opening another
tab drops what was typed without a question. Settings > Finding lifecycle can
show two bars. It is solved when a page has one bar and no tab loses text.

## Requirements

- **R1.** A settings page shows one save bar, whatever the number of sections. It
  names the changed settings, or the changed sections.
- **R2.** Opening another tab of the page keeps what was typed in the first. The
  bar stays, and counts the changes of every tab.
- **R3.** Save stores every changed section, one after the other. When one asks a
  question, the next waits for the answer. After a No or an error the rest is not
  sent, and every text is kept.
  Each section says itself when it is stored; nothing is timed. The tab of the
  section that stopped is opened.
- **R4.** While one value is wrong or missing, Save sends nothing: it opens that
  value's tab, says what is wrong and goes to the field.
- **R5.** Discard drops the changes of every section. Leaving the page asks once.
- **R6.** A switch or button that stores at once (turning AI triage on or off,
  Pause and Resume) sends only its own change and leaves unsaved text as typed.

## Acceptance scenarios

1. **Two tabs** (R1, R2)
   - Given a limit changed under Use cases
   - When Provider is opened, and Use cases again
   - Then the limit is still there and there was one bar all along
2. **Two sections** (R3)
   - When Save is pressed
   - Then the second section is sent after the first is stored
3. **An error in the first** (R3)
   - Then the second is not sent, and both texts are kept
   - A section stored before the error is no longer listed under "What changes"
4. **A change that asks** (R3)
   - When the answer is No
   - Then nothing is sent
5. **A wrong or missing value in another tab** (R4)
   - Then nothing is sent, that tab opens and the field has the focus
6. **A switch beside unsaved text** (R6)
   - Given a changed limit, or a changed AI source
   - When the changes are paused, or AI triage is turned off
   - Then only that is stored, the text is still there and the bar still counts it

## Permissions and isolation

Web only. Each section still sends its own request, with its own permission,
question, second factor and audit event. Reading and storing do not change. A tab
is mounted when it is first opened, so nothing is read earlier than before.

## Data

- Migration: none

## Interface

Settings > AI and Settings > Finding lifecycle. The bar is the one of every
settings page: "You have unsaved changes", "What changes", Discard, Save changes.

## Out of scope

- One request for all sections. Each has its own endpoint and rules; a section
  already stored is not taken back when the next one fails.

## Tests

| Requirement | Test |
|---|---|
| R1 to R5 | web `settings-save-scope.test.tsx` |
| R2 to R4 | web `ai-settings-page.test.tsx` (tabs, the source and a limit in one Save, an incomplete source) |
| R6 | web `ai-settings-page.test.tsx` |
| R1, R3 on Finding lifecycle | web `closure-settings/__tests__/one-save-bar.test.tsx` |
