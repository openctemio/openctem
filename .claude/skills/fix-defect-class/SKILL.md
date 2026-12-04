---
name: fix-defect-class
description: Fix a reported defect as a class instead of one instance - find every place with the same cause, fix it once in the shared component or helper, migrate the callers, add a detector, gate or test that fails before the fix and keeps the class from coming back, and ratchet any remaining debt down. Use for any UI defect report, and for backend defects whose shape can repeat (an inert worker query, a missing tenant filter, a dropped field on merge).
---

A defect reported once has usually shipped in several places. Fixing only the page in the report means it
returns on the next page. The fix is done when the whole class is gone and something fails if it comes back.

## 1. Name the class
- Write one sentence for the cause, not the symptom: "the filter trigger reserves room for a chevron that is
  absolutely positioned", not "the arrow floats on /scope".
- Decide what a detector would measure (a DOM box relation, a class name, a missing call, a query shape).

## 2. Find every instance
- `git grep` the markup, class names, component, helper or SQL shape across `web/src` and `server/`. In the
  web, check both apps (tenant pages and `web/console`).
- Do not trust grep for "which pages are reachable": navigation is config-driven. Count routes from
  `find web/src/app -name page.tsx` and the sidebar config instead.
- Run the existing detectors over every route (see `ui-screenshot-review`), not only the reported page.
- For backend shapes, list every query or worker with the same predicate or join and check each one against
  real data shapes (nullable columns, missing rows, a second gate that undoes the first).

## 3. Fix once, at the shared place
- Fix the shared component, hook, helper or query builder. If none exists, extract one and migrate every
  caller in the same PR. Prefer exporting class constants and hooks over copy-paste so variants cannot drift.
- A page-only fix is acceptable only when the problem is truly page-specific; say so in the PR.
- Keep the fix small and in one concern: one class per PR (a few closely related classes at most).

## 4. Make it fail if it returns
Pick the cheapest guard that would have caught it:
- a unit test of the shared component or helper (vitest, Go table test);
- a governance test or ratchet in `web/src/lib/__tests__/` (counts per file that may only fall);
- a lint or added-lines gate (`web/scripts/check-page-anatomy.sh`, `check-design-tokens.sh`,
  `check-separators.sh`, the console eslint rule), with a line-level escape that needs a reason;
- a layout detector in `web/e2e/helpers/layout-matrix.ts`, `layout-breaks.ts` or
  `web/e2e/design/layout-checks.ts`, with a spec that shows it firing on a minimal fixture.
Prove the guard: it fails on the code before your fix and passes after.

## 5. Detector changes land alone
A stricter detector reclassifies every route. Put a detector or harness change in its own PR, run it over all
covered routes first, fix or record what it finds, and only then build page fixes on top. Never bundle a
detector change into a page fix: CI then finds old defects on unrelated routes one shard at a time.

## 6. Debt only goes down
If the class cannot be removed everywhere in one PR, record the remaining instances in the gate's debt file
and lower it in later PRs. Never raise a count or add an entry to make your own change pass.

## 7. Verify and describe
- Re-run the detectors and re-capture the affected pages at phone, laptop and wide widths; look at them.
- The PR body states the class, how many instances were fixed and where, the guard added, and anything left
  (with the debt count).
