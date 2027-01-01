# Visual style: controls and lists

Part of [visual style](visual-style.md), under the same rules: a change to a
pattern changes its section in the same pull request, and the pictures use
invented data.

## Calm buttons and fields

A button has a pale edge and a field a clear one. Both sit on the card surface,
and only a floating layer casts a shadow.

| Light                                                                  | Dark                                                                 |
| ---------------------------------------------------------------------- | -------------------------------------------------------------------- |
| ![Calm buttons, light](../images/visual-style/calm-buttons-light.png) | ![Calm buttons, dark](../images/visual-style/calm-buttons-dark.png) |

**Use it** for every button and field, through the shared kit.

**Do not use** the field edge to make a button stand out (use the one primary
button), a shadow on a control, or a tint of the edge colour as its background.

**Component and tokens**: `src/components/ui/button.tsx` and
`src/components/ui/input.tsx`, on `--card`; `--button-border` (`--border` in
light, one step brighter in dark), `--input` for fields (3:1).

**Held by** `src/components/ui/__tests__/calm-controls.test.tsx`.

## The list surface

A list is one card on the page, with a pale frame and lighter lines between the
rows. The header and the pinned columns have the colour of the rows.

| Light                                                                  | Dark                                                                 |
| ---------------------------------------------------------------------- | -------------------------------------------------------------------- |
| ![List surface, light](../images/visual-style/list-surface-light.png) | ![List surface, dark](../images/visual-style/list-surface-dark.png) |

**Use it** for every list of objects, through the shared data table.

**Do not use** a list card inside another card to get the colour, or a tinted
header.

**Component and tokens**: `src/features/shared/components/data-table/data-table.tsx`
and `src/components/ui/table.tsx`; `--card`, `--border`, `--border-subtle`,
`--radius-lg`.

**Held by**
`src/features/shared/components/data-table/__tests__/data-table-list-surface.test.tsx`.

## Row chips

Labels in a list row are small and quiet: a fill or an edge, never both, with
space between them. The eye lands on a pale violet P0 and a pale red overdue
date.

| Light                                                            | Dark                                                           |
| ---------------------------------------------------------------- | -------------------------------------------------------------- |
| ![Row chips, light](../images/visual-style/row-chips-light.png) | ![Row chips, dark](../images/visual-style/row-chips-dark.png) |

**Use it** for every value that labels an object in a row or a card, through the
shared badge and chip components.

**Do not use** a second filled colour in a row to stress a fact, and do not
build a chip by hand.

**Component and tokens**: `src/components/ui/priority-badge.tsx`,
`status-lozenge.tsx`, `signal-chip.tsx` and `tone-chip.tsx`; `--prio-0-bg`,
`--tone-danger-bg`, `--warning`, `--radius-sm`.

**Held by** `src/components/ui/__tests__/calm-row-chips.test.tsx`.
