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
beside the rings of the exposure flow, and the figures of the key figures card.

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

## Soft frames inside a widget

The widget card is the only frame. Inside it, space and a light tint group
things, and a soft line divides them.

| Light                                                               | Dark                                                              |
| ------------------------------------------------------------------- | ----------------------------------------------------------------- |
| ![Soft frames, light](../images/visual-style/soft-frames-light.png) | ![Soft frames, dark](../images/visual-style/soft-frames-dark.png) |

**Use it** for every group, row, chip and status in a widget: a chip has a tint
or nothing, a divider is `--border-subtle`, a status is its icon and words.

**Do not use it** to hide a meaning. A dashed box that says something is missing
or can be added, a dashed or coloured line that says a source is stale or
failed, the thin edge of the posture grade and the edge of a surface that floats
(popover, tooltip) stay.

**Component and tokens**: the widget components of the dashboard kit,
inside `WidgetFrame` from
`src/components/dashboard-kit/widget-frame.tsx`; `--muted` and
`--border-subtle`.

**Held by** `src/components/dashboard-kit/__tests__/soft-frames.test.ts`.

## Key figures card

One figure leads with its split: a bar and a link for each part. The others
stand beside it, each in the logo corners; past SLA comes first.

| Light                                                               | Dark                                                              |
| ------------------------------------------------------------------- | ----------------------------------------------------------------- |
| ![Key figures, light](../images/visual-style/key-figures-light.png) | ![Key figures, dark](../images/visual-style/key-figures-dark.png) |

**Use it** for the few figures a dashboard opens with. The first leads only when
it is made of parts; without a split every figure is framed alike.

**Do not use it** for one figure beside its trend (that is a stat) or for a long
list of figures. No change is shown without a previous value, and a figure that
was not measured says so and has no link.

**Component and tokens**: `KpiStripViz` in
`src/components/dashboard-kit/story-viz.tsx`, with `FRAMED_FIGURE` and
`framedOverdue(overdue)`; the bar uses `--viz-prio-0` and `--viz-prio-1`.

**Held by** `src/components/dashboard-kit/__tests__/story-viz.test.tsx`.

## Permission group in parts

A group of permissions with consequences that differ, shown in the role sheets as
one card with named parts, one row per permission (box, name, one line of what it
opens) and a closing line on what no role can give. It adds no colour or shape of
its own.

**Use it** for the AI permissions.

**Do not use it** for the other modules, which keep their row of chips, and do not
give it a box that ticks the whole group.

**Component and tokens**: `AIPermissionGroup` in
`src/features/access-control/components/ai-permission-group.tsx`, on `--card`
with `--border`; the notice uses `--info`, the missing-permission line
`--warning`.

**Held by**
`src/features/access-control/components/__tests__/role-ai-group.test.tsx`.

## Organization chooser

The organization a connection will work in, chosen where it is made: the
consent page and the terminal code page.

| Light                                                                                 | Dark                                                                                |
| ------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| ![Organization chooser, light](../images/visual-style/organization-chooser-light.png) | ![Organization chooser, dark](../images/visual-style/organization-chooser-dark.png) |

**Use it** when the next action belongs to one organization and the person is in
several. It stands above the fields it applies to; with one organization there
is no chooser. Search appears above six, and on a phone the list is a bottom
sheet. An organization that will not open says why in its place, with one
action.

**Do not use it** to move around the console (that is the switcher in the
sidebar) or to filter a list.

**Component and tokens**: `OrganizationChooser` in
`src/features/tenant/components/organization-chooser.tsx` and
`OrganizationRefused` in
`src/features/mcp-oauth/components/organization-refused.tsx`, with
`useOrganizationChoice` from
`src/features/mcp-oauth/lib/use-organization-choice.ts`.

**Held by** `src/features/mcp-oauth/__tests__/device-organization.test.tsx`.

## Not seen since

An open finding that later checks no longer report. It never reads as fixed or
over.

| Light                                                           | Dark                                                          |
| --------------------------------------------------------------- | ------------------------------------------------------------- |
| ![Not seen since, light](../images/visual-style/not-seen-light.png) | ![Not seen since, dark](../images/visual-style/not-seen-dark.png) |

**Use it** on a finding's row (table and phone card) and in its page header, as
an outline chip with the date of the last sighting. A known exploited or P0
finding also gets one warning band in the page and drawer that asks for a
retest; the button shows only to someone who may verify, where a retest can
run.

**Do not use it** on a closed finding, and do not lower priority, deadline or
severity styling because of it.

**Words**: "Not seen since {date}", then "This does not mean it is fixed". Never
"gone", "resolved" or "no longer present".

**Component and tokens**: `NotSeenChip` in
`src/features/findings/components/cells/not-seen-chip.tsx` (`Badge` outline),
`FindingNotSeenBand` in
`src/features/findings/components/detail/finding-not-seen-band.tsx`
(`DetailCallout` warning tone); the rule is in
`src/features/findings/lib/not-seen.ts`.

**Held by** `src/features/findings/components/detail/__tests__/finding-not-seen-band.test.tsx`.
