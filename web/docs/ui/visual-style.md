# Visual style

The few things that make a screen look like this console: what they are, why, and
which component gives them. Sizes and per-screen rules are in the
[style contract](../ui-style-contract.md); the reasons behind the whole design are
in the [design principles](design-principles.md). No number from the contract is
repeated here.

A pattern is written here before it is used on a second page, and a change to a
pattern changes its section in the same pull request. The pictures use invented
data.

## Framed figure

A figure that stands alone beside a chart carries two corners of the logo, top
left and bottom right. The other two corners stay open.

| Light                                                                    | Dark                                                                   |
| ------------------------------------------------------------------------ | ---------------------------------------------------------------------- |
| ![Framed figures, light](../images/visual-style/framed-figure-light.png) | ![Framed figures, dark](../images/visual-style/framed-figure-dark.png) |

**Use it** for the figures that a chart is read against: the sources and outcomes
beside the rings of the exposure flow.

**Do not use it** around a chart, a ring, a list, a table or a whole widget, or
on every box of a page: it then stops pointing at anything. Do not add a second
frame inside or around it. The logo itself (`src/assets/brand/app-icon.svg`)
keeps its square corners; only the frame around a figure is rounded.

**Component and tokens**: `FRAMED_FIGURE` in
`src/components/dashboard-kit/framed-figure.ts`. The surface is `rounded-md`, the
corners are 17 px long and 3 px wide in `--border-strong`, on `--card`. They are
borders, so they stay visible in forced colours.

**Held by** `src/components/dashboard-kit/__tests__/exposure-flow.test.tsx`.

## Overdue frame

The same frame mirrored, top right and bottom left, in the colour of the overdue
number. The changed shape says "late" without relying on the colour alone.

| Light                                                                   | Dark                                                                  |
| ----------------------------------------------------------------------- | --------------------------------------------------------------------- |
| ![Overdue frame, light](../images/visual-style/overdue-frame-light.png) | ![Overdue frame, dark](../images/visual-style/overdue-frame-dark.png) |

**Use it** for a figure that counts what is past its deadline, while it is above
zero.

**Do not use it** at zero, or when the figure could not be counted: both take the
usual frame. Do not use it for other bad news such as a failure or a high
priority.

**Component and tokens**: `framedOverdue(overdue)` in
`src/components/dashboard-kit/framed-figure.ts`, with `--destructive`.

**Held by** `src/components/dashboard-kit/__tests__/exposure-flow.test.tsx`.

## Running light on flow lines

A short bright dash travels along a line in the direction the data moves. A
larger figure travels faster.

| Light                                                                   | Dark                                                                  |
| ----------------------------------------------------------------------- | --------------------------------------------------------------------- |
| ![Running light, light](../images/visual-style/running-light-light.png) | ![Running light, dark](../images/visual-style/running-light-dark.png) |

**Use it** on a line that carries something: a healthy source with data, and every
outcome with a figure.

**Do not use it** on a stale or failed source (their dotted, coloured line says
what is wrong) or on a line with nothing to carry. Under reduced motion, or with
motion off, there is no light at all: the line width and the figure carry the
volume. Do not thicken a line to make the light easier to see.

**Component and tokens**: `FlowWire` in
`src/components/dashboard-kit/flow-parts.tsx`, class `.animate-flow-light` in
`src/app/globals.css`, colour `--signal`. It stops while off screen or in a
hidden tab.

**Held by** `src/components/dashboard-kit/__tests__/flow-wires.test.tsx`.
