# One motion for every popup

- Status: Building
- Design: none. The assistant's own window: [assistant-window-motion.md](assistant-window-motion.md)

## Problem

Menus, dialogs, sheets and tooltips come from shared parts, but each has its own
time and curve. Three kinds of sheet on a phone move in three rhythms. The detail
panel takes half a second on every row click, and its backdrop is done long
before it. After closing a menu or a sheet, the label of its button pops up over
the page and stays. It is solved when each kind of popup has one time and one
curve, leaves faster than it comes, and leaves nothing behind.

## Requirements

- **R1.** One rule for each kind, in and out:

  | Kind | In | Out | Curve |
  |---|---|---|---|
  | Menu, popover, select, tooltip | 150 ms | 100 ms | `--ease` |
  | Dialog | 200 ms | 140 ms | `--ease` |
  | Side panel from 768 px | 280 ms | 180 ms | `--ease-sheet` |
  | Any other sheet | 320 ms | 200 ms | `--ease-sheet` |

- **R2.** A backdrop starts and ends with its surface.
- **R3.** The times and curves are tokens of the theme and are used by the shared
  parts only. A page sets none for a popup.
- **R4.** When a popup closes and gives the focus back to its button, the button's
  tooltip stays closed. Moving to the button with the keyboard still opens it, and
  so does the pointer.
- **R5.** A sheet that can be swiped follows the finger as before. Pressing while
  it moves turns it round from where it is.
- **R6.** With reduced motion no popup moves.
- **R7.** Nothing but the motion changes: no size, colour, place or order.

## Acceptance scenarios

1. **Every kind** (R1, R2)
   - When it is opened and closed
   - Then it and its backdrop use the times and the curve of the table
2. **Closed with Escape, or by a tap on Close** (R4)
   - Then the focus is on the button and no tooltip shows
   - When the person comes to the button with Tab, then its tooltip shows
3. **A sheet dragged down** (R5)
   - Then it is where the finger is; let go near the top it goes back, further
     down it closes
4. **Reduced motion** (R6)
   - Then no popup runs an animation; the assistant's sheet fades

## Permissions and isolation

Web only. No request, permission or stored data changes.

## Data

- Migration: none

## Interface

New tokens beside `--dur-fast`, `--dur` and `--ease`: `--dur-menu`,
`--dur-menu-out`, `--dur-out`, `--dur-panel`, `--dur-panel-out`, `--dur-sheet`.

## Out of scope

- Toasts and the bar of selected rows.
- Motion inside a page: steppers, gauges, the filter column of a list.
- The way a swiped sheet springs back when it is let go near the top.

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R4 to R6 | web `81-popup-motion.spec.ts` |
| R3 | web `popup-motion-guard.test.ts` |
| R4 | web `tooltip-focus-return.test.tsx` |
