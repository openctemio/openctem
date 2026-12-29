# Web Console End-to-End Tests

This directory contains [Playwright](https://playwright.dev/) end-to-end
tests that exercise the running stack (UI + API + database) through real
browser interactions. They are intentionally kept separate from the
Vitest unit suite under `src/`.

## Why a separate suite?

The unit tests under `src/` mock the API and run against a virtual DOM
(`jsdom`). They are fast but cannot catch:

- Route protection regressions (cookies, redirects, middleware)
- Auth + multi-tenant context handoff
- API + UI contract mismatches (a backend rename that breaks the
  frontend would compile and unit-test fine but blow up in the browser)
- Real navigation flows that depend on cookies, SWR cache, and form
  state at the same time

These E2E tests address those gaps with a small, high-signal set of
tests that cover the console's most user-visible flows.

## Specs

One row per file in `specs/`, sorted by name. The rows are not padded: a longer
row would change every other line, and two branches would then each keep a whole
copy of the table (`merge=union` in `.gitattributes`).

<!-- prettier-ignore-start -->

| Spec file (`specs/`) | What it covers |
| --- | --- |
| `01-login-and-invitation.spec.ts` | Login form rejection, successful login, invitation preview |
| `02-asset-relationship-multiselect.spec.ts` | Asset list, relationships tab, multi-select picker |
| `03-tag-crud.spec.ts` | Add and remove tags from an asset |
| `04-findings-asset-filter.spec.ts` | `?assetId=` filter on /findings |
| `05-owner-picker.spec.ts` | Asset owner picker open + search |
| `07-finding-drawer-writes-once.spec.ts` | Finding drawer saves each change once |
| `07-sensor-row-actions.spec.ts` | Sensor list row actions |
| `08-finding-detail-header.spec.ts` | Finding detail page header |
| `08-finding-proof-of-fix.spec.ts` | Finding page, Proof of fix: one row per way to prove the fix, each with its own state and actions |
| `08-finding-property-rows-phone.spec.ts` | Label and value rows on a phone: a value too long for its line stands under its label, from the left |
| `09-landmarks-and-names.spec.ts` | Page landmarks and accessible names |
| `10-scan-detail-runs.spec.ts` | Scan detail and its runs |
| `11-settings-access.spec.ts` | Settings pages respect permissions |
| `12-settings-reachability.spec.ts` | Every settings page is reachable |
| `13-validation-reachability.spec.ts` | Validation pages are reachable |
| `14-campaigns.spec.ts` | Campaigns of every kind on one page; the old Fix list link opens it filtered |
| `15-route-protection.spec.ts` | Signed-out redirects and public routes |
| `16-dialog-layout.spec.ts` | Dialog header and actions stay put while the body scrolls |
| `16-request-budget.spec.ts` | How many API requests a full load of each page may send, none of them twice (`request-budget.json`) |
| `17-new-scan-layout.spec.ts` | New Scan wizard: no step scrolls sideways |
| `18-pentest-finding-editor.spec.ts` | Pentest finding: evidence, publish, closed campaign, edit at 375px |
| `19-scan-lifecycle.spec.ts` | Scan create, edit (name, targets, duration), run, run view |
| `20-sensor-tool-settings-drawer.spec.ts` | Expanded tool settings stay reachable in the sensor drawer |
| `21-findings-toolbar-layout.spec.ts` | Findings toolbar: two rows that never reflow into each other |
| `21-remediation-task-from-findings.spec.ts` | Create a task from findings, open it, hold and resume it |
| `22-dashboard-home.spec.ts` | Dashboard at phone and desktop width, light and dark: widgets render, axe, no sideways scroll |
| `23-findings-selection.spec.ts` | Findings list selection resets; phone card checkbox and menu |
| `25-findings-quick-views.spec.ts` | View picker in the Findings title, keyboard, pins   |
| `26-findings-filters.spec.ts` | Add filter, chips, unknown filter, pass-through filters |
| `26-flat-shell.spec.ts` | The page area reaches the edges of the window: no floating card around it |
| `26-query-apply-explicit.spec.ts` | Query mode sends nothing while the person types; Enter applies |
| `26-query-editor-controls.spec.ts` | Query mode on Findings: help, expand and run inside the field, readable colours, Enter runs |
| `26-query-editor-floating.spec.ts` | Query editor in a dialog: its suggestions float above the dialog and are never cut |
| `26-query-editor-in-flow.spec.ts` | The expanded query editor grows in place and moves only the list below it |
| `26-query-suggestions.spec.ts` | Query field suggestions: common fields first, ids last, grouped, explained; phone gutter |
| `27-dashboard-header-phone.spec.ts` | Dashboard header: one toolbar row at 390px and at 1440px |
| `28-dashboard-edit-chrome.spec.ts` | Dashboard edit mode: widget headers fit at 1440px and 390px |
| `29-dashboard-add-widget-sheet.spec.ts` | Add a widget sheet: nothing past its edges, one-row tabs |
| `30-drawer-text-layout.spec.ts` | Drawers: no word broken over two lines, one size per meta line, nothing under 12px |
| `30-finding-detail-requests.spec.ts` | Finding page: one read per resource, no connector list for other tools |
| `30-findings-triage-and-views.spec.ts` | Triage button opens triage mode, always-on Priority, columns in the URL |
| `31-finding-drawer-evidence.spec.ts` | Finding drawer: request and response of the newest detection, match marked, secrets masked |
| `31-page-rhythm.spec.ts` | Page block gaps are the spacing tokens; metric strip rules |
| `read-error-is-not-empty-*.spec.ts` | Every page and tab with every read answering 500: no empty state, no tick, no 0 |
| `32-assets-filters.spec.ts` | Asset Add filter, chips, no eager tag or business-unit load |
| `32-assets-view-switcher.spec.ts` | List and category switcher on /assets stays at the far right of the title row |
| `33-ticketing-connection-errors.spec.ts` | A failed ticketing connection is worded from its code, offers the fix, shows no id |
| `33-watchers-phone.spec.ts` | Watchers on a phone: nobody is removed by one stray tap |
| `34-destructive-confirm.spec.ts` | Deleting for good asks for the name first, on a phone and a desktop |
| `34-scans-list-layout.spec.ts` | Scan list at 390px and 1440px: no overlapping text, state on the title line |
| `35-assets-row-anatomy.spec.ts` | Asset rows: one height, type line, a time; axe; no h-scroll at 375px |
| `35-list-toolbar-stability-other-lists.spec.ts` | List header holds still: Vulnerabilities, CVE catalog, Emerging threats |
| `35b-list-toolbar-stability-attack-surface.spec.ts` | List header holds still: Exposures, Technologies, Certificates |
| `35c-list-toolbar-stability-operations.spec.ts` | List header holds still: Sensors, Scan runs, Credential leaks, Scan workflows |
| `36-findings-triage-mode.spec.ts` | Triage mode: keys-only session over ten findings, request budget, a11y, Exit |
| `36-list-toolbar.spec.ts` | One list toolbar: search first, joined filter trigger, `/` and Escape, phone width, axe |
| `37-pentest-template-editor.spec.ts` | Finding-library template: create, then edit at 375px |
| `38-assets-vocabulary.spec.ts` | Asset criticality vs risk wording, one-line phone card, open findings count |
| `39-assets-list-states.spec.ts` | Asset search keeps typed keys, toolbar on error, last page, empty default list |
| `39-my-work.spec.ts` | My Work: tab counts match their lists, the review queue decides in place, a request can be withdrawn |
| `40-dashboard-exposure-flow.spec.ts` | Dashboard exposure flow and intake at phone and desktop width, light and dark, axe |
| `40-filter-chips-row-phone.spec.ts` | Filter chips row at 390/375px: locked chip and chips never overlap, search on its line |
| `40-sensor-onboarding.spec.ts` | Add sensor: one panel, on the empty Sensors page and in the dialog |
| `41-assets-service-facts.spec.ts` | Asset service facts: whole chips and +N at 1280/1440/1920, no table side-scroll, axe |
| `41-attack-path-canvas.spec.ts` | Attack path canvas at 1440px (zoom 1, keys, hover, axe), list view at 390px, error state |
| `41-attack-surface-review.spec.ts` | Attack surface Review: one decisions list, old links keep working, fits a phone |
| `41-sensor-enrollment-tokens.spec.ts` | Enrollment tokens tab and create form: fits a phone, axe |
| `41-sensor-policy-suggestion.spec.ts` | Sensor drawer: the suggested local policy as one host command, on a phone and a desktop, axe |
| `42-attack-surface-badge.spec.ts` | The count on the Review tab is the number of decisions the page shows |
| `42-vulnerability-page.spec.ts` | Vulnerability page: every section renders for a CVE the seed reported |
| `43-new-scan-review-coverage.spec.ts` | New Scan review: skipped targets by reason, neutral, searchable, 1440/390px, axe |
| `44-ctem-scope-to-inventory.spec.ts` | Scope a domain, one asset per name, URL text never widens scope, exclusions |
| `44-scan-targets-step.spec.ts` | Targets step at 390/1440px: one footer row, Next never locks, ranked fixes |
| `44-sidebar-phone-drawer.spec.ts` | Phone sidebar drawer: one scroller, one filled row, rows hold still, footer never clips |
| `44-vulnerabilities-list.spec.ts` | Vulnerabilities list: rows, strip filters, parity with findings, Back, 390px, axe |
| `45-findings-approvals-queue.spec.ts` | Approval requests: approve, reject and withdraw real requests; never one's own |
| `45-new-scan-free-nav.spec.ts` | New Scan at 390/1440px: open any step, live summary, paste a list, Create gated with a link to the problem |
| `45-sensor-repair-dialog.spec.ts` | Re-pair a sensor: reason, revoke-now offer, code in the command, 1440/390px, axe |
| `45-settings-modules.spec.ts` | Modules: groups open, dependencies by name, preview turns dependents off together, 390px, axe |
| `46-shell-dashboard-defects.spec.ts` | Command palette opens a CVE, empty receipts text, dashboard names in the list |
| `47-assets-attention-queue.spec.ts` | Assets, Needs attention: reasons and rows side by side at the full width |
| `47-attack-surface-review-queue.spec.ts` | Attack surface Review as a decision queue at the full width; old links open the right entry |
| `47-fix-next-epss.spec.ts` | Fix next rows: EPSS bar beside the due date, nothing cut at 1440px and 390px |
| `48-notification-bell.spec.ts` | Notifications popover fits its content; only the item list scrolls |
| `49-phone-card-fields.spec.ts` | Phone cards of every list: title and fields, nothing cut |
| `49-sensors-list.spec.ts` | Sensors list: default columns fit 1440px, one line per row with the reason for attention |
| `50-asset-detail-no-shift.spec.ts` | Asset page: no layout shift while its panels load (390px, 1440px) |
| `50-dashboard-surface-widgets.spec.ts` | Dashboard widgets: new on the attack surface, certificate expiry, accepted risks ending |
| `50-finding-detail-no-shift.spec.ts` | Finding page: no layout shift while its bands and side panels load (390px, 1440px) |
| `50-metric-strip-no-shift.spec.ts` | Metric strips and /attack-surface hold still while their numbers load (1440, 390) |
| `50-shell-banner-no-shift.spec.ts` | A platform notice does not push the page down on reload (390px) |
| `51-cicd-settings.spec.ts` | CI/CD Settings: every section on one page, `?section=` scrolls, 1440/390px, axe, budget |
| `51-dashboard-editor-actions.spec.ts` | Dashboard + editor toolbars fit at 390/1440px, sticky editor bar, added widget focused |
| `51-dashboard-intel-widget.spec.ts` | Dashboard widget: emerging threats that affect you |
| `51-dashboard-quality-widgets.spec.ts` | Dashboard widgets: closure quality, campaign progress, false positives |
| `51-sidebar-footer-pinned.spec.ts` | Settings and Help stay at the sidebar bottom while the nav scrolls (desktop, phone) |
| `52-cicd-lists.spec.ts` | CI/CD Pipelines and Runs at 1440/390px: no sideways scroll, axe, request budget |
| `52-dashboard-flow-layout.spec.ts` | Exposure flow and intake follow the width of their own card |
| `52-team-outside-members.spec.ts` | A team with outside members turns full-data roles off up front and names them (390px too) |
| `53-asset-discovery-lineage.spec.ts` | Asset page: how a subdomain was found (chain, link to its domain), 1280/390px, no sideways scroll |
| `53-attack-surface-discovery.spec.ts` | Attack surface Discovery: four stages, Run, Abort all asks first (1440, 390), API stubbed |
| `53-attack-surface-exposure-items.spec.ts` | Exposure items list and by-asset view at 1440/390px: no sideways scroll, axe, defaults |
| `53-attack-surface-posture.spec.ts` | Attack surface Posture: opens from the overview, shows a grade or why there is none |
| `53-sensors-phone.spec.ts` | Sensors at 390/1440px: strip never overlaps, tabs and search fit, legend, figures agree |
| `54-asset-neighborhood-graph.spec.ts` | Asset sheet graph: an address reaches its root domain, sibling addresses grouped then expanded |
| `54-attack-surface-views.spec.ts` | Attack surface: one level of tabs, swiped on a phone, no sideways scroll |
| `54-scanner-addresses.spec.ts` | Proxies settings at 390/1440px: scanner addresses card, sources, allowlist formats, fit |
| `55-welcome-account-space.spec.ts` | Account space (no organization): proxy redirects to /welcome, slim shell at 390/1440px |
| `56-assets-inventory-search.spec.ts` | Asset inventory search: type as a filter token, Query edits the same filter as text |
| `56-exploration-page.spec.ts` | Exploration: status sentence and grouped list, on a desktop and a phone |
| `56-organization-switch.spec.ts` | Organization switch: list root without query, no row or id of the old org, second tab, back button; page and session agree |
| `57-header-right-group.spec.ts` | Top bar, right group: order, size and contrast of its controls |
| `57-invitation-accept.spec.ts` | Accept lands in the joined organization (own one, none, 390px); accepted link offers Open |
| `58-phone-bar.spec.ts` | Phone bar and drawer: sizes, order and contrast |
| `58-sign-in-journeys.spec.ts` | Sign-in journeys: method x rule x first-time/returning, while signed in; no logout loop, every stop explained; an authenticator setup keeps its QR code (known failures in `sign-in-journeys.known-failures.txt`) |
| `sign-in-keeps-typing.spec.ts` | A refused sign-in keeps the focus and selects the password: typing on loses no letter, Enter pressed three times sends one request |
| `59-table-sticky-header.spec.ts` | Every shared table keeps its column header in view |
| `60-popup-edge-gutter.spec.ts` | /findings popups at 375-1440px: 16px gutter, by trigger; header More = sheet below 768px |
| `81-popup-motion.spec.ts` | Time and curve of every kind of popup and its backdrop, no tooltip after closing, reduced motion, a sheet under the finger |
| `61-picker-touch-keyboard.spec.ts` | A picker does not open the on-screen keyboard by itself |
| `61-row-and-bulk-menus.spec.ts` | Row menus and the bulk bar's More: a bottom sheet on a phone when long |
| `62-list-toolbar-stability.spec.ts` | List header holds still: Findings |
| `62-overlay-right-edge.spec.ts` | Below 768px a full-width sheet reaches the right edge of the window |
| `62-shell-scroll-after-navigation.spec.ts` | A page opened from the sidebar starts at its top |
| `62-stale-feed-banner-holds-still.spec.ts` | The notice about outdated vulnerability data moves nothing in a list header |
| `62b-list-toolbar-stability-assets-scans.spec.ts` | List header holds still: Assets, Scans |
| `63-findings-list-states.spec.ts` | Findings list states: first run, no match, error, no access, stale, partial counts |
| `63-findings-phone-cards.spec.ts` | Findings on a phone: card order and "Show 25 more" |
| `64-findings-masked-rows.spec.ts` | A findings row and a phone card never show a secret or an e-mail address in clear |
| `66-first-sign-in.spec.ts` | First Google sign-in (fake provider): closed sign-up, invitation, member, 2FA organization, password 2FA |
| `67-organization-sign-in.spec.ts` | Sign-in through the organization's own provider (Google stand-in): first and later, return page, older session, signing in again, several organizations |
| `66-phone-card-bounds.spec.ts` | Phone cards stay compact whatever the data holds |
| `72-attack-surface-page-changes.spec.ts` | Page changes: change list, diff sheet with hostile text, watches; desktop and phone |
| `72-paths-node-lists-count.spec.ts` | Web tab path tree: a node that counts open findings lists them |
| `73-prioritization-routes.spec.ts` | Prioritization pages render; Sync status shows a feed the console does not know |
| `74-sidebar-header-icons.spec.ts` | The two icons at the end of the sidebar header sit on one vertical line |
| `75-layout-breaks-detector.spec.ts` | Detector self-test: a label cut by its frame |
| `75-layout-breaks-layer-walk.spec.ts` | Detector self-test: tabs and folded sections inside a detail sheet |
| `75-layout-breaks-modal-overflow.spec.ts` | Detector self-test: choices that overlap and a dialog that scrolls sideways |
| `75-layout-breaks-select-clip.spec.ts` | Detector self-test: a select value cut with no ellipsis |
| `75-layout-checks-detector.spec.ts` | Detector self-test: clipped and overlap checks read boxes as they are drawn |
| `75-layout-matrix-chip-overflow.spec.ts` | Detector self-test: a chip list that shows only "+4" though there is room |
| `75-layout-matrix-controls.spec.ts` | Detector self-test: shapes of controls (dead space, floating actions) |
| `75-layout-matrix-detector.spec.ts` | Detector self-test: the layout matrix detectors flag their defect and stay quiet otherwise |
| `75-layout-matrix-header-gap.spec.ts` | Detector self-test: neighbouring table header targets that overlap or sit under 2 px apart |
| `75-layout-matrix-hollow-card.spec.ts` | Detector self-test: a card with a large empty area at its bottom |
| `75-layout-matrix-placeholder-phone-table.spec.ts` | Detector self-test: unfilled `{name}` placeholders and tables on a phone |
| `75-layout-matrix-repeated-rows.spec.ts` | Detector self-test: a list that repeats the same line |
| `75-layout-matrix-surfaces.spec.ts` | Detector self-test: page header and content surfaces |
| `75-layout-matrix-table-cells.spec.ts` | Detector self-test: content cut at a table cell's edge |
| `75-layout-matrix-table-rows.spec.ts` | Detector self-test: labels stacked on several lines of a row |
| `75-layout-matrix-text-classes.spec.ts` | Detector self-test: overdrawn, tiny, raw and blank text |
| `75-layout-matrix-text-size.spec.ts` | Detector self-test: text with no size class |
| `75-layout-matrix-under-pinned.spec.ts` | Detector self-test: text under a pinned layer, a notice that stays while scrolling |
| `75a-layout-breaks-lists.spec.ts` | Lists and their overlays at 390/1024/1280/1440 px, en and vi, long data: overlaps, broken words, cuts, English in vi (also the full sweep) |
| `75b-layout-breaks-settings.spec.ts` | The same checks on the settings pages |
| `75c-layout-breaks-shell.spec.ts` | The same checks on the home, the landing pages and the pages opened signed out |
| `75d-layout-breaks-detail.spec.ts` | The same checks on a web origin's Paths tab and its endpoint sheet |
| `75-field-edges-detector.spec.ts` | Self-test of the field edges check: a capped field, an empty column |
| `75e-layout-matrix.spec.ts` | The routes in `LAYOUT_ROUTES` through the full matrix of window sizes (only with `LAYOUT_MATRIX` set) |
| `75h-field-edges.spec.ts` | Form pages and dialogs: every full-size field ends where its section or dialog ends, none longer than 960 px |
| `75f-layout-breaks-sensors.spec.ts` | /sensors and its drawer: every tab and folded section at 390px and 1440px |
| `75g-layout-breaks-scans-remediation.spec.ts` | The same checks on the vulnerability, attack surface, scan and remediation lists |
| `76-list-paging.spec.ts` | Every list opens its second and last page without an error |
| `80-assistant-motion.spec.ts` | How the assistant's window opens and closes, frame by frame, at 1440px and 390px, in English and Vietnamese |
| `77-assistant-window.spec.ts` | The assistant's button and window: ask, larger, no request before opening, clear of bars and pager, out of the way while a phone scrolls; the filter behind an answer opens the same list |
| `79-assistant-settings.spec.ts` | Settings of the assistant: it says that it is off, and a limit is saved and read back |
| `77-scan-by-tag-or-filter.spec.ts` | A scan's targets by tag or filter: count, save, and the rule on the scan's page |
| `sibling-holds-still-*.spec.ts` | One file per section. Switching between its pages moves nothing they share: title, main button, tabs, view switch, search row |
| `news-holds-still.spec.ts` | A new record and larger numbers, arriving on an open page, move no title, button, tab, lead or search row |
| `sibling-lead-scope.spec.ts` | The numbers in the lead rows are the totals of the lists a member can open |
| `79-finding-ai-contributions.spec.ts` | Findings filter "AI took part" and the Activity panel of a finding an AI worked on, at 1440 and 390 with screenshots |
| `78-ai-work-start.spec.ts` | AI work from the browser: choose findings, set the limit on the estimate screen, start the trial |
| `84-focus-return.spec.ts` | After Escape the focus is back on what opened a menu, popover, dialog or sheet, also from a menu item, a dialog and a drawer |
| `lost-page-files.spec.ts` | A page whose files are lost, late or replaced by an upgrade works again or says so. `LOST_FILES=all` tries every file instead of a sample (the nightly run does) |
| `82-filter-sheet-once.spec.ts` | The Filters sheet of every list on a phone shows each filter once, in English and Vietnamese |
| `92-name-column-while-loading.spec.ts` | The Name column of the Needs attention lists has a readable width while the rows are held back, at 1440 and 768 |

<!-- prettier-ignore-end -->

Each spec is designed to:

- **Skip gracefully** when prerequisites are missing (no env, no seed
  data) so the suite stays green on a fresh clone.
- **Avoid hard-coded copy** in favour of role/label selectors so the
  tests survive UI tweaks and i18n.
- **Document its TODOs** — every spec ends with a comment block listing
  the deeper assertions that should be added once the relevant
  data-testid hooks or API helpers exist.

## Setup

1. Install Playwright browsers (first time only):

   ```bash
   npm run e2e:install
   ```

2. Copy the env template and fill in real credentials:

   ```bash
   cp e2e/.env.example e2e/.env
   $EDITOR e2e/.env
   ```

   You need at minimum:
   - `E2E_USER_EMAIL` — seed admin/owner user
   - `E2E_USER_PASSWORD` — that user's password
   - `E2E_TENANT_SLUG` — slug of the tenant they belong to

   Optional:
   - `E2E_BASE_URL` — defaults to `http://localhost:3000`
   - `E2E_API_BASE_URL` — for tests that hit the API directly
   - `E2E_LOCALE` — override the browser locale (defaults to `en-US`)

3. Make sure the web app and API are running (monorepo: `server/` and `web/`):

   ```bash
   # in server/
   make dev

   # in web/
   npm run dev
   ```

   One account drives every test, so raise the API's per-user read limit
   for the stack under test (`RATE_LIMIT_READ_PER_MIN=3000`). At the default
   of 120 reads a minute the parallel run gets 429s and their error toasts
   cover the menus the tests click.

### Sign-in

Each worker signs in once (`fixtures/authenticated-page.ts`, a worker-scoped
fixture) and every test in that worker reuses the saved session through
`storageState`. Signing in per test hit the API's sign-in limit (5 a minute
per address). One session per worker, not one shared by all workers, keeps
refresh-token rotation inside one process. A refused sign-in waits for the
limit window and retries. The saved session is signed in again when a test
starts and it is more than 8 minutes old: the API's access token lasts 15
minutes and spends the refresh token on its first renewal, so a saved session
that outlived its access token ended with "the same sign-in was used from two
places" on the first test that started after the 30 second rotation grace.

## Running

```bash
npm run e2e               # headless run, all specs
npm run e2e:headed        # show the browser as it runs
npm run e2e:ui            # interactive Playwright UI runner
npm run e2e:report        # open the most recent HTML report
```

The request budget spec (`16-request-budget.spec.ts`, budgets in
`request-budget.json`) loads every dashboard page. While changing one page,
check only that page with `E2E_BUDGET_ROUTES=/ npx playwright test
e2e/specs/16-request-budget.spec.ts` (comma-separated routes); CI always
checks every page.

By default the suite uses Chromium only. Tests tagged `@phone` also run on
WebKit with an iPhone 13 viewport when `E2E_WEBKIT=1` is set (install it
once with `npx playwright install --with-deps webkit`):

```bash
E2E_WEBKIT=1 npx playwright test --project=webkit-mobile --workers=1
```

## Layout

```
e2e/
├── README.md                       # this file
├── .env.example                    # copy to .env and fill in
├── fixtures/
│   └── authenticated-page.ts       # custom test fixture (logged-in page)
├── helpers/
│   ├── assets.ts                   # openFirstAssetSheet()
│   ├── auth.ts                     # loginAs(), gotoDashboardPath()
│   ├── env.ts                      # env loading + skip-on-missing
│   └── table.ts                    # dataRows(), firstDataRow()
├── ci/                             # CI stack: compose.yml, make-env.sh, seed.sh
├── design/                         # design gate: manifest, references, fixtures (../docs/ui/design-gate.md)
└── specs/                          # NN-name.spec.ts, see the table above
```

## Writing new tests

Use the authenticated fixture for any test that needs a logged-in
session:

```ts
import { test, expect } from '../fixtures/authenticated-page'

test('my new flow', async ({ page, e2eConfig }) => {
  await page.goto('/some-page')
  // ...
})
```

For tests that exercise unauthenticated flows (login, register, public
invitation preview) import `test` from `@playwright/test` directly.

### Tag every test

CI runs only the specs a change needs. Each test (or its enclosing
`test.describe`) declares an area tag with Playwright's tag option:

```ts
test.describe('Findings list', { tag: ['@findings'] }, () => { ... })
test('sign in', { tag: ['@auth', '@smoke'] }, async ({ page }) => { ... })
```

- Area tags are the ones under `tags` in `impact-map.yml` (`@findings`,
  `@assets`, `@scans`, ...). A spec that crosses areas lists several.
- `@smoke` joins the set that runs with every change (keep it to about eight
  specs that prove the app works), `@serial` marks a spec that cannot share a
  worker, `@budget` the every-page request budget check.
- A new feature area also needs its paths under `areas` in
  `web/e2e/impact-map.yml`; a path nobody mapped makes CI run every spec.
- `node e2e/ci/select.mjs check` (from `web/`) is the gate Web CI runs: it
  fails on an untagged test. `node --test e2e/ci/select.test.mjs` runs the
  selector's tests. Locally, `npx playwright test --grep @findings` runs one area.

### Selector guidelines

- **Prefer roles and accessible names** (`getByRole`, `getByLabel`).
- **Avoid CSS class selectors** — they break on Tailwind/CVA refactors.
- **Use `data-testid`** when there is no semantic alternative, and add
  the attribute on the source component in the same PR.
- **Use regular expressions** for any user-facing text so the test
  survives small copy changes and basic localisation.

### Skipping gracefully

When a test depends on seed data that may not be present, use:

```ts
const row = await firstDataRow(page)
test.skip(!row, 'Need at least one X — seed it to enable this test')
```

Do not use `getByRole('row').nth(1)` for "the first row": an empty table
renders one full-width "No ... yet" row, which is visible and is not data.
`dataRows()` / `firstDataRow()` in `helpers/table.ts` match rows with at
least two cells.

In CI a skip counts as a hole in the suite: `e2e/ci/check-skips.mjs` runs after
the tests of each job and fails it when a test was skipped that
`e2e/ci/skips.txt` does not name with an owner and a reason.

For data `e2e/ci/seed.sh` always creates, use `needsSeeded(!!row, 'an asset')`
from `helpers/seed.ts` instead: it skips locally and fails in CI, where a
missing row means the test looked at the wrong thing.

This keeps the suite useful as a smoke test on a fresh tenant while
giving teams with seed data the full coverage.

## Troubleshooting

- **All tests skip with "missing env vars"** — copy `e2e/.env.example`
  to `e2e/.env`.
- **Login times out** — check that the API is actually running on the
  port your `E2E_BASE_URL` points to and that the seed user can log in
  manually in a real browser.
- **"No assets in tenant"** — most tests need at least one asset; seed
  one via the API or the UI before running.
- **Random 429s, toasts covering menus** — raise `RATE_LIMIT_READ_PER_MIN`
  on the API under test (see Setup).
- **A sign-in pauses for up to a minute** — expected. The API allows 5
  sign-ins a minute per address, and the suite makes more than that from
  one address. Sign in through `submitSignIn` / `loginAs` in
  `helpers/auth.ts`: on "Rate limit exceeded" they wait for the window and
  submit again, instead of timing out.
- **Tests pass locally, fail in CI** — bump `workers: 1` in
  `playwright.config.ts` (already the default for `CI=true`) and check
  for tests that depend on shared state.

## CI integration

The platform console (`web/console`) has its own suite, config and workflow:
`web/console/e2e/README.md`, `web/playwright.console.config.ts`,
`.github/workflows/console-e2e.yml`. It reuses `helpers/page-anatomy.ts` and
`helpers/axe.ts` from this directory (the page-anatomy rules of
`specs/31-page-rhythm.spec.ts` live in that helper), and its specs are never
picked up by this config or `ci/select.mjs`.

`.github/workflows/web-e2e.yml` runs the suite on pull requests and in the
merge queue when `web/` (or a shared file) changed — the routing is
`.github/scripts/changed.sh`, so an API-only change does not start it. A pull
request or queue group runs the specs its changed files map to (plus the
`@smoke` set), split into 1 to 7 shards; a push to `develop` and the nightly run
run all of them. See [E2E impact selection](../../server/docs/development/ci-cd.md#e2e-impact-selection).

The job builds the production images (API, web) with the Actions
layer cache, generates the stack's secrets (`e2e/ci/make-env.sh`), starts `e2e/ci/compose.yml` (Postgres, Redis, migrations, API
with `RATE_LIMIT_READ_PER_MIN=3000`, web), seeds a tenant with
`e2e/ci/seed.sh` (owner, assets, two sensors, 15 findings, a remediation
task) and runs `npm run e2e` with `CI=true`. On failure it uploads
`playwright-report/`, `test-results/` and the API and web logs.

The same stack runs locally (move the ports if 3000/8080 are taken):

```bash
docker build -t local/openctem-server:e2e --target production server
docker build -t local/openctem-web:e2e web
bash web/e2e/ci/make-env.sh        # web/e2e/ci/.env: random secrets (git-ignored)
docker compose -f web/e2e/ci/compose.yml up -d --wait
(set -a; . web/e2e/ci/.env; bash web/e2e/ci/seed.sh) > web/e2e/.env
cd web && CI=true npm run e2e
```

No password or secret is written in the repository. `make-env.sh` generates
every one per run (the workflow masks them in the log); `e2e/ci/.env.example`
lists the variable names.
