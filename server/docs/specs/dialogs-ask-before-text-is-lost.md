# Dialogs ask before typed text is lost

- Status: Building
- Design: none

## Problem

About forty dialogs and side panels dropped what a person typed when they were
closed by Escape, a click outside or the close button. All three happen by
accident. Forms built on the form kit asked first, the others did not. It is solved
when no dialog of the console loses typed text by accident.

## Requirements

- **R1.** Escape, a click outside and the close button of every dialog and side
  panel ask first while a field in it holds typed text that is not saved.
- **R2.** Cancel closes a form at once, also one that knows of its own changes:
  pressing it is a decision. An editor of a whole layout or a list of steps (the
  dashboard editor, the workflow form) is the exception: Cancel asks when something
  was changed, because one click would drop a long piece of work.
- **R3.** "Keep editing" returns to the form as it was. "Discard" closes it.
- **R4.** Nobody is asked when nothing was typed, when the text is back to what it
  was, for a search text, or when the form saved and closed itself. Text that was
  saved in a dialog that stays open is not asked about either; text typed after
  the save is.
- **R5.** A form that already asks keeps its own question, and asks once.

## Acceptance scenarios

1. **Escape in an edit dialog** (R1, R3)
   - Given a dialog with a changed name
   - When Escape is pressed
   - Then "Discard your changes?" is asked, and "Keep editing" shows the typed name
2. **Nothing typed** (R4)
   - Then it closes at once
3. **Only a search** (R4)
   - Given an asset picker with a search text
   - Then it closes at once
4. **Saved, and the panel stays open** (R4)
   - Given a note that was saved in a side panel
   - When Escape is pressed
   - Then it closes at once. It asks after a failed save, and when more was typed
     while the save ran
5. **The form kit** (R5)
   - Then one question is asked, not two

## Permissions and isolation

No server change. Values stay in the memory of the page. A password is never
copied: only whether its field is empty is read.

## Data

- Migration: none.

## Interface

One question, the same as in the form kit. It sits in the shared dialog and side
panel, so a new dialog has it without doing anything.

A dialog that saves a field and stays open says so itself (`markSaved`), with the
text as it was sent.

## Out of scope

- The new scan wizard and the edit scan dialog have no Cancel button. Their close
  button asks.
- Leaving a page by a link, the browser's Back button or closing the tab: the page guard
  (`useUnsavedChangesGuard`) asks.
- A choice, a chip or a step that is no longer on screen: a form with those tells
  the form kit itself (`dirty`).

## Tests

| Requirement | Test |
|---|---|
| R1 to R5 | web `components/ui/__tests__/unsaved-guard.test.tsx` |
| R1, R3 on the edit dialogs of the console | web `components/ui/__tests__/dialogs-keep-typed-text.test.tsx` |
| R4, saved in place | web `campaign-checklists-tab.test.tsx`, `lib/__tests__/unsaved-input.test.ts` |
| R2, R5 | web `forms-kit.test.tsx`, `workflows-page.test.tsx`, `edit-sensor-dialog.test.tsx` |
