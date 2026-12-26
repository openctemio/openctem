---
name: ui-screenshot-review
description: Self-review the web UI with screenshots - drive a local stack or the design-gate mock API with demo data, capture each page at phone, laptop and wide widths in light and dark, en and vi, with rich, long, empty and one-row data, run the layout detectors in the page, actually look at every image, judge against the UI rules, and turn every defect into a class fix. Use before calling a UI change done, when asked to audit a page or area, or when a UI defect is reported.
---

Rules to judge against: `web/docs/ui/design-principles.md` (the questions in it), `.claude/rules/ui.md`, `web/docs/ui-style-contract.md`, `web/docs/ui/shared-kit.md`.
Fixing what you find: the `fix-defect-class` skill.

## 1. Data: demo only, read-only
- Use your own local stack (organization and user from `bootstrap-admin`, demo rows from the SQL in
  `server/migrations/seed/` such as `seed_components_demo.sql`, plus made-up records you add) or the
  design gate's mock API (`web/e2e/design/fixtures/`, sets `sample`, `long`, `empty`; see
  `web/docs/ui/design-gate.md`). Both are safe to screenshot and to change.
- Never review against an installation that holds real customer data unless you are told to, and then
  read-only: open tabs, drawers, menus and dialogs and cancel; never create, edit or delete. Screenshots of
  real data never go into git, PRs, issues or reports; describe defects by page and component only.
- Never print credentials or environment values; sign in with a test account from your own environment.
- Data that is hard on the layout matters: long names, every signal on one row (scores, KEV, ransomware use,
  long title), many chips, empty values, zero and one row, Vietnamese text. A fixture without them hides
  defects that real data shows.

## 2. Capture
- Playwright from a scratch directory outside the checkout. One browser, one page at a time; close the page
  after each capture and restart the browser every 25 pages or so (it leaks memory).
- Widths: at least 390x844 (phone), 1280x800 or 1440x900 (laptop) and 1920x1080 (wide); for acceptance the
  full matrix in `web/e2e/helpers/layout-matrix.ts` (`MATRIX_V2`: 360 to 2560). Light everywhere, dark on a
  sample of pages, vi on a sample to catch overflow.
- Per page: the page at rest, every tab, the first row's detail sheet and each of its tabs with folded
  sections expanded, the row menu, the filters sheet on a phone, the main dialogs. Full-page captures, plus
  the viewport alone for sticky bars.
- Run the detectors in the page where practical, they are the automated form of this review:
  `layoutIssues()` in `web/e2e/design/layout-checks.ts` (sideways scroll, clipped text, overlap, popups
  near the edge, small touch rows, misaligned tabs; it reads boxes as drawn, so the page behind an open
  layer, inert content and items scrolled out of their scroller are not reported), `web/e2e/helpers/layout-matrix.ts` (past-panel
  controls, cut text, wasted rows, duplicate actions, wide stretch, joined field and button, empty tail,
  cut meaning) and `web/e2e/helpers/text-breaks.ts`. The specs run them for you:
  `LAYOUT_MATRIX=v2 LAYOUT_ROUTES=/findings LAYOUT_SWEEP_OUT=<dir> npx playwright test e2e/specs/75e-layout-matrix.spec.ts`.

## 3. Look, for real
Open every image (Read the PNG) and judge it. No defect claim and no "looks fine" without looking. Check:
- nothing clipped or cut without an ellipsis (text, chips, badges, buttons, underlines, icons); no overlap;
  no sideways page scroll; nothing pushed past its card, column or dialog;
- list rows on one line, the name readable, fixed columns never cut, no dead room before the row action,
  nothing in the list header that moves between loading and loaded;
- controls in one row share one height; trailing icons sit at the control's end, not floating mid-way; no
  dead space inside a control; focus ring absent at rest;
- one shared component per pattern (does this toolbar, tab strip, empty state or chip look like its siblings
  on other pages?); labels 12 px or more;
- plain words, no " · " separators, no untranslated keys, no raw ids or enum values, no value repeating its
  label, the same title for an object everywhere;
- empty values as `EmptyCell` or `EmptyState`, never a bare "-"; no accent stripes on cards;
- not crammed: one job per screen, detail as an overlay; on a phone, tabs in one swipe row and action menus
  as bottom sheets; wide screens used for content, not whitespace.

## 4. Report and fix
- Group findings into classes (one cause, many places). For each: the pages where it shows, the screenshot
  path (local only), the shared component at fault.
- Fix each class with `fix-defect-class`: one PR per class, with a detector or test that fails before the fix.
- Re-capture the same pages after the fix and look again. Say honestly which pages, widths or states you did
  not look at.
- Screenshots stay in your scratch directory and are deleted when the work is done.
