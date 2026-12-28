# The assistant's window opens and closes with a motion

- Status: Building
- Design: none. The window itself: [in-product-assistant.md](in-product-assistant.md), R17

## Problem

On a larger screen the assistant's window is there in one frame and gone in one
frame, and its button with it. Nothing shows that the window came from the button
and went back to it. On a phone its sheet takes half a second, in and out. It is
solved when the eye can follow both, and nobody has to wait for them.

## Requirements

- **R1. Opening, larger screens.** The window grows out of the button: opacity 0
  to 1 in 90 ms; from 10 px lower and 86 % of its size to its place in 260 ms,
  quick start and soft landing, from the centre of the button. The button fades
  out in 110 ms, once the window is there.
- **R2. Closing, larger screens.** The same way back in 140 ms, then the window
  leaves the page. The button is there again at once and gets the focus as before.
- **R3. Phone.** The sheet rises from the lower edge over its whole height in
  320 ms and leaves in 200 ms. Swiping it down works as before. No other sheet
  changes.
- **R4. Nothing moves inside.** The first frame has the layout of the last one.
  Only data that arrives later fades in.
- **R5. Pressing during the motion turns it round** from where it is.
- **R6. Closing loses nothing**: not the text being typed, not an answer being
  written. While it closes, the window takes no press and no focus.
- **R7. Reduced motion.** A fade of 100 ms, on every screen; nothing moves.
- **R8.** Only opacity and transform are animated.
- **R9. The button's label** leaves the page at once when the window starts to
  open. After closing it stays away until the pointer has left the button and
  comes back, or the button is reached with the keyboard.

## Acceptance scenarios

1. **Opening** (R1, R3, R4, R8)
   - Given a page at 1440 px or 390 px, in English or Vietnamese
   - When Ask is pressed
   - Then the first frame is not the finished window, every box inside it already
     has its final size and place in the window, and no box moves after the end
2. **Closing** (R2, R3)
   - When the window is closed
   - Then it is seen on its way out in more than one frame, then it is gone, and
     the button has the focus
3. **Closed while it opens** (R5)
   - Then it never gets larger again on its way out
4. **Opened while it closes** (R5, R6)
   - Then it never gets smaller again, and the typed text is still there
5. **Reduced motion** (R7)
   - Then the window is never moved or scaled, only faded
6. **A toast during the closing** (R2)
   - Then toasts and the end of the page keep clear of the button, as before

7. **The label of the button** (R9)
   - Given the pointer rests on the button and its label shows
   - When the window is opened and closed again without moving the pointer
   - Then the label is never on the page together with the window, and does not
     come back
   - When the pointer leaves the button and returns, or the button is reached
     with Tab, then the label shows

## Permissions and isolation

Web only. No request, permission or stored data changes, and nothing more loads
before the window is first opened.

## Data

- Migration: none

## Interface

The assistant's button and window. Three curves join the motion tokens of the
theme: `--ease-enter` for what arrives, `--ease-exit` for what leaves, and
`--ease-sheet` for what slides in from an edge. A browser
without entry transitions shows the window at once, as today.

## Out of scope

- The motion of other menus, dialogs, drawers and toasts.
- The step between the normal and the large window.

## Tests

| Requirement | Test |
|---|---|
| R1 to R5, R7, R8 | web `80-assistant-motion.spec.ts` |
| R2, R5, R6 | web `window.test.tsx` (leaving, coming back) |
| Scenario 6 | web `corner-clearance.test.tsx` |
