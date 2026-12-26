---
paths:
  - "web/**"
---

# UI rules (tenant app and platform console)

The maintainers judge the UI by what they see on a real screen. What it should
feel like, and why, is in `web/docs/ui/design-principles.md`. The written
contract is `web/docs/ui-style-contract.md` (sizes, type roles, page anatomy,
lists, overlays, responsiveness) and `web/docs/ui/shared-kit.md` (which shared
component serves which pattern). These rules are the short form; the
`web-change`, `fix-defect-class` and `ui-screenshot-review` skills are the
procedures.

## One pattern, one component

- A pattern that repeats (page header, list toolbar, search, filters, tables,
  tabs, settings sections and save bar, dialogs, confirmations, danger zone,
  empty, loading and error states, status chips) is one shared component, used
  the same way on every page of both apps. No page hand-rolls one.
- A defect reported on one page is a class: fix it in the shared component,
  migrate every caller that copied the markup, and add a detector or a test that
  would have caught it (`fix-defect-class` skill).
- Gates that hold this: the console eslint rule "One shared component per
  pattern", `web/scripts/check-page-anatomy.sh`, `web/scripts/check-design-tokens.sh`,
  the governance tests in `web/src/lib/__tests__/`. Their debt lists only go down.

## Text

- Every visible string goes through i18n with en and vi values in the same PR
  (`literal-ui-text-ratchet.test.ts`).
- Plain words a security analyst already uses; no internal design vocabulary
  in labels. API values may keep internal names, the label does not.
- No " · " or "•" separators in UI text (`web/scripts/check-separators.sh`):
  render metadata as separate elements. Avoid em dashes in UI copy and docs;
  use a period, comma, colon or parentheses.
- Labels are 12 px or more, through the type roles (`text-cap`, `text-cap-m`,
  ...), never a hand-set smaller size (`label-floor-ratchet.test.ts`).
- Never show raw ids or enum values to people. Tool and type names come from
  one shared display-name map with en and vi.
- A value never repeats its label ("Confidence: 99%", not "Confidence: 99%
  confidence"). One title text for an object everywhere it appears.

## Layout

- Do not cram. One screen, one job: the primary content gets the full width;
  detail opens as an overlay (`DetailSheet`) on demand, not as a permanent side
  panel. About seven default columns at 1440 px, the rest in the Columns menu;
  at most five headline numbers (`MetricStrip`, only numbers that open a filtered
  view).
- List rows stay on one line. Fixed-content columns (type, dates, status,
  counts, switches) size to content and are never cut; only the name column
  flexes and truncates with a tooltip. Columns declare a kind (`KIND_LAYOUT` in
  the shared `DataTable`), never a px width. No dead space before the row
  action.
- Controls in one row share one height (control scale 32, dense 28, entry pages
  36; below 768 px 36, as in "Sizes" of the style contract). Use tokens from
  `web/src/styles/theme.css`, never raw colours, radii, shadows or heights.
- Empty: `EmptyState` for an empty section or list; `EmptyCell` inside a table
  cell. Never a bare "-".
- No coloured left or top accent stripes on cards. State is a pill, a dot with
  text, an icon or the number's own colour.
- Brand: ink `#0A1628` and paper; the teal accent marks the place to act (focus
  ring, the page's one primary action, links). Dark surfaces sit on the ink hue.
  No gradients.
- Focus rings show from the keyboard only (`focus-visible`).
- Wide screens are real screens: pages use 1920 to 2560 px for content, not
  whitespace; only long prose keeps a reading width.

## Navigation and phone

- At most one tab row per screen. A sub-view is a section of its parent with a
  link, or a peer tab in the one row. A segmented control is an in-page view
  mode only, never route navigation (`check-page-anatomy.sh` refuses a new
  `SegmentedLens`).
- On a phone, page tabs are one row that swipes sideways (the shared tabs
  scroller with snap and an edge fade, active tab scrolled into view); they
  never wrap. Toolbars and filters keep the "no hidden control" rule: filters
  go behind the Filters button.
- Below 768 px, "more" action menus and anything typed into open as a bottom
  sheet titled with the object (rows 48, destructive item last); small choice
  menus stay anchored. Popups keep a 16 px gutter, never wider than the viewport
  less 32, never covering their trigger. Tooltips are never the only place a
  fact lives.

## Power, simple, secure

- One obvious main action with safe defaults; advanced options folded, never
  removed. Bulk select on every list. Preview counts before a bulk or
  destructive act; undo where possible. Errors name the fix and offer it as a
  button.
- A signed-in person always reaches their own account settings, even with no
  organization or with an unmet organization sign-in rule; a 401 from a
  tenant-scoped call never logs the person out.

## Checking your work

- `npm run validate`, the vitest files of the touched areas, and the design gate
  for pages in `web/e2e/design/manifest.ts`.
- Look at the page yourself at phone (390), laptop (1280 to 1440) and wide
  (1920+) widths, light and dark, en and vi, with long, empty and one-row data
  (`ui-screenshot-review` skill). A change to a layout detector lands in its own
  PR, swept over every covered route first.
