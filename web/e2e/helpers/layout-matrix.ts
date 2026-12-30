import { test, type Page } from '@playwright/test'
import { submitSignIn } from './auth'
import { findTextClasses, type TextClassBreaks } from './text-classes'
import { findTextSizes, type TextSizeBreaks } from './text-size'
import { findHeaderGaps, type HeaderGapBreaks } from './header-gap'

/**
 * MVP acceptance v2: the viewport matrix
 * and the detectors that the first acceptance pass missed at 390, 1024 and
 * 1440 px only (owner reports 2026-11-22):
 *   - the finding rail's watchers control ran past its column near 2000 px;
 *   - /my-work spent whole rows on "Updated ..." and "Top N of M" at iPad width;
 *   - /remediation/campaigns cut its Due column ("..., overd") with no ellipsis
 *     at 1024 px with the left sidebar expanded.
 *
 * Kinds (each a list of plain lines, empty when the page passes):
 *   pastPanel        a control whose box runs past its column, rail or frame
 *                    (not a node of a zoomable canvas: React Flow)
 *   cutText          text cut at a frame or table scroller edge, no ellipsis
 *   wastedRow        a toolbar row above the first data row that holds only
 *                    meta text or one small control and is mostly empty;
 *                    facts are content (a MetaLine of label and value, a <dl>,
 *                    a bordered fact card), a notice or a lone label is not
 *   duplicateAction  two primary buttons with one name or one target
 *   wideStretch      at 1900 px and up: a field or text line wider than 960 px,
 *                    or a side rail more than 400 px from its content (in a
 *                    grid wider than 960 px: a capped frame does not stretch)
 *   joined           a field and a button side by side less than 8 px apart
 *                    (the kit gap), not one segmented group: /scope's Filters
 *                    button against its search box. A field under a sticky or
 *                    fixed bar is on another layer than the bar's buttons
 *   emptyTail        the full-page picture is more than 1.5x as tall as the
 *                    bottom of its last visible content (and taller than the
 *                    window): a boxed list's height leaked into the page, or
 *                    the picture grew by a scroller nobody scrolls the page with
 *   cutMeaning       a text that ends in an ellipsis (text-overflow) or a line
 *                    clamp that hides lines, so part of what it says is lost:
 *                    "takes no new jo…", "mất kết nối, SDK, heart…" (owner
 *                    reports 2026-11-25). Exempt only (a) a cell of a name or
 *                    title column (`data-column-kind="name"`, the DataTable's
 *                    name kind and the phone card's title) and (b) an element
 *                    opted out with `data-cut-tooltip`, each only while its
 *                    full text is reachable: a `title`, `aria-label` or
 *                    `aria-description` holding it, or a tooltip trigger. A
 *                    line reads `cut "<visible>…" of "<full>" at <selector>`.
 *   hollowCard       a framed card (rounded, bordered, with a background) whose
 *                    last visible content ends more than max(64 px, 30% of the
 *                    card's height) above its inner bottom edge: a row floor
 *                    or a stored height left a blank band (the dashboard's
 *                    CTEM loop stood 120 px above its tiles, owner 2026-11-26).
 *                    Exempt: (a) a card in a row whose neighbour fills it
 *                    (equal-height rows are by design: the neighbour sets the
 *                    height), and (b) the fill areas of HOLLOW_FILL, whose
 *                    whole box is content: a chart's plot box, a zoomable
 *                    canvas, the shared empty state (it centres itself in the
 *                    room it is given). A line reads `card ends <gap>px below
 *                    its last content (<height>px tall) at <selector>`.
 *   underPinned      a notice that stays while the page scrolls, or text under
 *                    a pinned (sticky or fixed) layer (owner report v0.25.0,
 *                    wide desktop: the "vulnerability data not loaded" banner
 *                    sat above the scrolling page and its content slid out
 *                    under it). A notice takes its own room in the flow and
 *                    scrolls away with the page. Run in `main` only (not in an
 *                    overlay), after the other checks: the page scroller (the
 *                    shell's `#content` when it scrolls, else the document) is
 *                    moved to its top, 60% of the window down and its end, and
 *                    put back where it was. Reported:
 *                    (1) text under a pinned layer: a visible text (its box cut
 *                    to every clipping ancestor and the window) that a sticky
 *                    or fixed element not holding it covers, where
 *                    `elementFromPoint` at the middle of the overlap hits that
 *                    element: by a layer at the top edge with the scroller at
 *                    its top, by one at the bottom edge with it at its end
 *                    (that text can never be scrolled out from under it), and
 *                    by a notice layer at any scroll. A bar that is not a
 *                    notice may cover text the page has scrolled past (a
 *                    sticky toolbar or table header: the text comes back by
 *                    scrolling). Exempt: a pinned part of a table over cells
 *                    of the same table (sticky header, frozen column), and
 *                    toasts (a passing layer, not layout). A line reads
 *                    `"<text>" under <selector> (<position>, <scroll>)`.
 *                    (2) a pinned notice: a notice (`role=alert|status`,
 *                    `[data-slot=alert]`, a child of `[data-slot=shell-banners]`)
 *                    that did not move while the scroller moved, either outside
 *                    the scroller, at least half its width and directly above
 *                    it (it eats the page's height), or pinned itself inside
 *                    it. A line reads `notice "<text>" stays while the page
 *                    scrolls at <selector>`.
 *   deadSpace        a control with a trailing icon (combobox, menu or popup
 *                    button, a button ending in an svg) whose icon stands more
 *                    than 12 px from its inner end, or more than 16 px after
 *                    its text ("Target: All" sized for "Known exploited", its
 *                    chevron mid-way, owner 2026-11-27). The second is asked
 *                    of filter tokens, menu buttons and buttons only (a
 *                    select field may be given a width, its chevron pinned to
 *                    its end), and not of one holding one width by design
 *                    (`data-hold-width`, a ToolbarSlot) or filling its column
 *   floatingAction   a list row's (li, listitem, 480 px and wider) kit button
 *                    with nothing of the row after it, yet more than 64 px
 *                    from both the row's start and its end ("Validate" mid-way
 *                    along a 1500 px "Waiting for you" row)
 *   tallControl      a button, select or filter token more than 1.5x (and
 *                    12 px) taller than the median of the controls beside it
 *                    in its flex or grid row (a select wrapped onto 3 lines)
 *   pastEdge         a control past the window's edge, or past the page
 *                    column (#content), outside a box made to scroll sideways
 *                    (table scroller, tab strip, canvas, `data-scroll-x`, or a
 *                    box that does scroll sideways): toolbar buttons cut at
 *                    the window's right edge
 *   sizeMismatch     controls side by side in one row (a toolbar, a header, a
 *                    button group) that differ in height or centre line, or
 *                    whose buttons (or fields) differ in font size
 *                    (probeRowMix of helpers/page-anatomy.ts with `fonts`, on
 *                    the page, not over an overlay): "All severities" wrapped
 *                    taller than the search beside it
 *   unfilledPlaceholder  visible text that still shows a `{name}` placeholder
 *                    of its catalog string ("Imports choose it as format
 *                    {format}."), outside code, a field and an editor.
 *                    Reported in the run's JSON, not yet failed on (see
 *                    MATRIX_REPORT_ONLY)
 *   phoneTable       at 480 px and narrower, a table wider than the box that
 *                    shows it (it scrolls sideways) or a cell taller than
 *                    three lines: a list without its phone card layout
 *                    (sensor products, scope letters). Reported only, like
 *                    unfilledPlaceholder
 *   cellCrowd        in a table row or a ruled list row, a text line or a
 *                    chip closer than 3 px (the kit pads 4, a glyph may
 *                    overhang its line by 1) to the row's ruled top or bottom
 *                    edge, or across it ("Ransomware" crossing the row's
 *                    bottom border)
 *   repeatedRows     three or more consecutive rows of one list (ul, ol,
 *                    role=list) that read the same once numbers, addresses
 *                    and ids are taken out: the same issue on ten addresses
 *                    belongs in one row with its count (audit 2026-11-27 D1)
 *   cardPerRow       five or more framed boxes (all four borders, rounded)
 *                    stacked one per row, each at least 90% of its column
 *                    wide and at most 200 px tall: a list drawn as boxes,
 *                    where one bordered list holds the same (audit D3)
 *   rowWrap          in a list table (the shared DataTable), a cell whose
 *                    chips sit on more than one line, or a row more than 4 px
 *                    taller than the table's usual (median) row: every row is
 *                    one line at the table's density (owner 2026-11-30, the
 *                    asset list's Labels cell four chips tall)
 *   chipCut          a chip in a table cell drawn past the edge of a box that
 *                    clips it, or with its text cut and no ellipsis ("Google
 *                    Tag M" cut at the Labels column's edge)
 *   chipOnlyOverflow a table cell whose chip list shows only its "+N" opener
 *                    while the cell has 64 px or more free: at least one chip
 *                    (cut to its ellipsis) fits there (owner 2026-12-01, the
 *                    asset list's Labels showing "+4" beside 300 px of room)
 *   columnDeadRoom   on a content-sized table, a column whose header and
 *                    content use under 40 % of its width on every row, with
 *                    64 px or more left over (250 px blank after Service
 *                    facts); the checkbox, row menu, decision and name
 *                    columns are left out: the room a frame has over is the
 *                    name's (the one column that flexes, decision D6)
 *   cellClip         in any table (a DataTable, the ui/table primitives, a raw
 *                    table, a role=table or role=grid list), what a cell
 *                    draws (text, an icon, an image) cut by a box of the
 *                    cell that clips it, with no ellipsis or clamp to say so:
 *                    ten run dots then "100%" cut to one stroke at the Recent
 *                    runs column's edge (owner 2026-11-30, /scans). The
 *                    cell's ellipsis does not reach text inside an
 *                    inline-flex box, so the cut was bare. Chips are chipCut's
 *   needlessTruncation  a cell whose text ends in an ellipsis at its column's
 *                    edge while another column of the same table leaves at
 *                    least the missing width, and 24 px, unused ("Discover +..." beside
 *                    a Name column with 300 px to spare)
 *   cutBesideName    on a content-sized table, a cell of any column but
 *                    the row's name ending in an ellipsis at its column's
 *                    edge while the name column is wider than its readable
 *                    width (TITLE_COMFORT, 240 px) by at least the missing
 *                    width: the name gives way first (decision D6, /scans:
 *                    "Workflow" and "Completed" cut beside a 435 px name)
 *   headerAlign      a number column (kind `number`, or every value a
 *                    number) whose values sit at one side and its header at
 *                    the other (the run count at the end, "Runs" at the start)
 *   headerTextAction below 640 px, a text button (wider than tall) among a
 *                    page header's actions: on a phone they are icon squares,
 *                    a text button squeezes the title (a select or listbox
 *                    trigger shows its value and is left out)
 *   tileAtRest       a metric tile drawn filled (its background is not its
 *                    strip's) while the address holds no query: a tile is
 *                    highlighted only as the filter it applies
 *   zeroCaption      a metric tile that reads 0 over a caption naming a
 *                    failure ("Failed", "Overdue", "Offline"...) with no
 *                    number and no "no"/"none"/"all" in it
 *   rawValue         a whole text that is a raw value: true, false, null,
 *                    undefined, NaN or [object Object] (outside code, fields
 *                    and `data-raw-text`)
 *   barePronoun      "You" / "Bạn" (or "me" / "tôi") alone in its block, with
 *                    no label: "Assigned to you", not "You" (a button, menu
 *                    item, option, table cell, label or avatar is left out)
 *   dottedLink       text with a dotted underline, or an inline box with a
 *                    dotted bottom border: it reads as a broken link; a hint
 *                    is HintText (an info icon)
 *   titleCutByBadge  a queue or phone card title cut (an ellipsis or a
 *                    clamp) while the card's state badge shares its line
 *   switchLabelGap   a Switch whose label (`label[for]`) is not on its line:
 *                    tops more than a line apart and centres more than 3/4
 *                    of a line apart
 *   tokenDeadRoom    a filter token whose clear mark stands more than 22 px
 *                    after its chevron (the clear button stretched). Room
 *                    after a token's value or its last mark is deadSpace's
 *   sheetToken       in the Filters sheet, a token more than 24 px narrower
 *                    than its column (a token there is a full-width field;
 *                    one stretched with its chevron or clear mark short of
 *                    its end is deadSpace's)
 *   tokenTwice       with the Filters sheet open, a filter shown both in the
 *                    sheet and in the toolbar behind it
 *   stripNoCue       on a mouse or trackpad, a tab strip that hides tabs past
 *                    an edge without a scroll button at that edge (the fade
 *                    alone reads as a cut label on a desktop)
 *   bareCounts       rows of a tree or list holding two or more bare numbers
 *                    with no column header naming them
 *   toolbarFields    a list toolbar holding more than one text field: a list
 *                    has one search; an add field goes into the add surface
 *                    (a FormDialog opened by the toolbar's add action)
 *   unlabelledField  a text field (input or textarea) with no visible label
 *                    (`label[for]`, a wrapping label or `aria-labelledby`
 *                    text on screen), unless it is a search box: a field
 *                    with an accessible name and a search icon drawn inside
 *                    it (the list search, a command palette, a picker). A
 *                    field named only by its placeholder or an aria-label
 *                    reads as a filter: "example.com" above "Search
 *                    domains" on /scope/domain-proof
 *   controlDeadRoom  at the default desktop size (1440 px), a button or select
 *                    trigger (64 px and wider) whose content (text, icons,
 *                    chips) uses under 55 % of its width with 24 px or more
 *                    left over after its padding and the kit gaps: the
 *                    findings Group select stood about 300 px wide for the
 *                    one word "Group" (owner report 2026-12-01). The width a
 *                    ToolbarSlot holds for the widest text the control can
 *                    show counts as content (the header holds still when a
 *                    value is chosen). Left out: a
 *                    form field with a visible label (a form lines its
 *                    fields up), a control that fills its column, a grid
 *                    track or a flex row (it grows by design). Also an open
 *                    kit menu or select list wider than 1.6 times its widest
 *                    item (with the menu's own padding) and wider than its
 *                    trigger: the matrix opens the page's select and menu
 *                    triggers to measure them (`findMenuDeadRoom`). A line
 *                    reads `"<name>" uses <n> % of its <w>px (<d>px empty)`
 *                    or `menu of "<trigger>" <w>px for a <i>px widest item`.
 *   pageDeadRoom     from 1440 px, a page whose content (everything under the
 *                    page header and tabs that paints: text, borders, fills,
 *                    images, controls) ends before 70% of the page's width,
 *                    with nothing beside it: a column capped in one corner
 *                    and an empty strip on the right (Assets › Needs
 *                    attention at 2000 px, owner 2026-12-01). A page whose
 *                    only block is an empty state is not counted. A line
 *                    reads `content ends at N% of the page (X of Y px)`.
 *                    The bar is 75%, and a form page is measured too: every
 *                    page shares one frame (web/docs/ui-style-contract.md,
 *                    "Page widths"). A tab strip's full-width rule is not
 *                    content; the panel under it is (owner 2026-12-20)
 *   edgeDisagree     from 1440 px, a framed block (a border or a fill: a
 *                    card, a notice, a table, a section's hairline) in one
 *                    column of the page (the page stack, a settings column,
 *                    a settings section's rows) that ends more than 16 px
 *                    before the column's end: one block capped by its own
 *                    max-width beside blocks that run to the column's edge
 *                    (a 56rem notice under a full-width list, owner
 *                    2026-12-19). Text is not measured: a paragraph wraps
 *                    at the reading measure by design. A line reads
 *                    `"<block>" ends N px before its column (X of Y px)`
 *   noticeOffColumn  from 1024 px, a notice the shell draws (a platform
 *                    notice, support access, the vulnerability data notice,
 *                    the console's update and emergency notices) whose box
 *                    does not start and end with the page's column within
 *                    2 px: over a settings form it ran the whole window
 *                    (owner 2026-12-19). A line reads
 *                    `notice "<text>" spans X..Y px, the page X..Y px`
 *   frameEdges       from 1440 px, a page whose stack or page header does not
 *                    start and end within 2 px of the shell's one page frame
 *                    (the content column less the 24 px page gutter), or a
 *                    page with no page stack: a settings page centred at
 *                    394..1738 px beside a list at 280..1873 px at 1920 px
 *                    (owner 2026-12-20). The full-bleed views of
 *                    FRAME_FULL_BLEED (a canvas that is the whole page) are
 *                    the only routes left out. A line reads
 *                    `page spans X..Y px, the page frame X..Y px`
 *   narrowCanvas     from 1440 px, a chart, canvas or diagram (200 px and
 *                    wider) in a framed card that leaves more than 30% of the
 *                    card's inner width empty: a fixed-size drawing in a wide
 *                    card. A line reads `svg W px in a C px card (N% empty)`
 *   narrowTable      from 1440 px, a table under 90% of its frame's inner
 *                    width. A line reads `table W px in a F px frame`
 * The ones from unfilledPlaceholder to bareCounts, narrowCanvas, narrowTable,
 * edgeDisagree and noticeOffColumn are reported only for now
 * (MATRIX_REPORT_ONLY), and so are the kinds of
 * helpers/text-classes.ts (actionOverlap, tinyText, rawI18n, blankName,
 * brokenTokens, ungroupedNumber). headerGap (helpers/header-gap.ts: two
 * neighbouring table header targets overlapping or less than 2 px apart)
 * fails the run like the kinds above.
 */

type TextBreaks = TextClassBreaks & TextSizeBreaks & HeaderGapBreaks

export type MatrixBreaks = TextBreaks & {
  pastPanel: string[]
  cutText: string[]
  wastedRow: string[]
  duplicateAction: string[]
  wideStretch: string[]
  joined: string[]
  emptyTail: string[]
  cutMeaning: string[]
  hollowCard: string[]
  underPinned: string[]
  deadSpace: string[]
  floatingAction: string[]
  tallControl: string[]
  pastEdge: string[]
  sizeMismatch: string[]
  cellCrowd: string[]
  repeatedRows: string[]
  cardPerRow: string[]
  rowWrap: string[]
  chipCut: string[]
  chipOnlyOverflow: string[]
  columnDeadRoom: string[]
  cellClip: string[]
  needlessTruncation: string[]
  cutBesideName: string[]
  headerAlign: string[]
  unfilledPlaceholder: string[]
  phoneTable: string[]
  headerTextAction: string[]
  tileAtRest: string[]
  zeroCaption: string[]
  rawValue: string[]
  barePronoun: string[]
  dottedLink: string[]
  titleCutByBadge: string[]
  switchLabelGap: string[]
  tokenDeadRoom: string[]
  sheetToken: string[]
  tokenTwice: string[]
  stripNoCue: string[]
  bareCounts: string[]
  toolbarFields: string[]
  unlabelledField: string[]
  controlDeadRoom: string[]
  pageDeadRoom: string[]
  edgeDisagree: string[]
  noticeOffColumn: string[]
  frameEdges: string[]
  narrowCanvas: string[]
  narrowTable: string[]
}

export const MATRIX_KINDS: (keyof MatrixBreaks)[] = [
  'pastPanel',
  'cutText',
  'wastedRow',
  'duplicateAction',
  'wideStretch',
  'joined',
  'emptyTail',
  'cutMeaning',
  'hollowCard',
  'underPinned',
  'deadSpace',
  'floatingAction',
  'tallControl',
  'pastEdge',
  'sizeMismatch',
  'cellCrowd',
  'repeatedRows',
  'cardPerRow',
  'rowWrap',
  'chipCut',
  'chipOnlyOverflow',
  'columnDeadRoom',
  'cellClip',
  'needlessTruncation',
  'headerAlign',
  'toolbarFields',
  'unlabelledField',
  'controlDeadRoom',
  'frameEdges',
  'pageDeadRoom',
  'headerGap',
]

/**
 * Detectors that report into the run's JSON but do not fail it yet: a new
 * class is measured over a full sweep first, then moves to MATRIX_KINDS
 * with the debt that sweep finds.
 */
export const MATRIX_REPORT_ONLY: (keyof MatrixBreaks)[] = [
  'unfilledPlaceholder',
  'phoneTable',
  'headerTextAction',
  'tileAtRest',
  'zeroCaption',
  'rawValue',
  'barePronoun',
  'dottedLink',
  'titleCutByBadge',
  'switchLabelGap',
  'tokenDeadRoom',
  'sheetToken',
  'tokenTwice',
  'stripNoCue',
  'bareCounts',
  'narrowCanvas',
  'narrowTable',
  'edgeDisagree',
  'noticeOffColumn',
  'cutBesideName',
  'actionOverlap',
  'tinyText',
  'rawI18n',
  'blankName',
  'brokenTokens',
  'ungroupedNumber',
  'oversizeText',
  'mixedSizes',
]

/**
 * Full-bleed views: the page is one canvas that fills the content column, so
 * frameEdges does not measure it. Each entry names its view; nothing else is
 * left out.
 */
export const FRAME_FULL_BLEED: Record<string, string> = {}

/** Widths of the v2 matrix with the height of their device class. */
export const MATRIX_V2: { width: number; height: number }[] = [
  { width: 360, height: 780 },
  { width: 390, height: 844 },
  { width: 430, height: 932 },
  { width: 768, height: 1180 },
  { width: 820, height: 1180 },
  { width: 1024, height: 820 },
  { width: 1180, height: 820 },
  { width: 1280, height: 900 },
  { width: 1440, height: 900 },
  { width: 1920, height: 1080 },
  // A 2560 x 1440 screen at 125 % (a 25 to 27 inch desktop).
  { width: 2048, height: 1152 },
  { width: 2560, height: 1440 },
]

/** The reduced set for CI shards (LAYOUT_MATRIX=ci). */
export const MATRIX_CI = [390, 1024, 1440, 1920]

/**
 * Widths where the stored sidebar preference (cookie `sidebar_state`) changes
 * the layout: from 1024 px the sidebar is expanded or collapsed by that
 * preference. Below 1024 px it is always the icon rail (hooks/use-mobile.ts),
 * so 768 and 820 px have one layout only and run once.
 */
export const SIDEBAR_WIDTHS = [1024, 1180, 1280]

/**
 * Signed-out pages: run in a fresh context, without the signed-in session.
 * /oauth/device is not one: it needs a session (the proxy sends a signed-out
 * visitor to /login), so the matrix opens it signed in, as spec 75c does.
 */
export const AUTH_ROUTES = [
  '/login',
  '/register',
  '/forgot-password',
  '/reset-password',
  '/verify-email',
]

const submit = (page: Page) => page.locator('main button[type="submit"]').first().click()
const shown = (page: Page, sel: string) =>
  page
    .locator(sel)
    .first()
    .waitFor({ timeout: 15_000 })
    .catch(() => {})

/**
 * E-mail states need a stack whose platform e-mail goes to a mail catcher
 * (Mailpit): E2E_MAIL_API is its HTTP API. The accounts are example.com ones
 * the stack seeds: mail-reset@example.com (verified) and
 * mail-verify-1..120@example.com (not verified).
 */
const MAIL_API = process.env.E2E_MAIL_API
const MAIL_VERIFY_POOL = 120

/*
 * Password and link requests share a per-address limit of three a minute. The
 * matrix stack puts a small proxy in front of the web that
 * gives each request its own client address, and only that web trusts it
 * (TRUST_PROXY_HEADERS=true). The spec sends no forwarding headers itself.
 */

/** The newest message to an address in the mail catcher, as text. */
async function mailTo(page: Page, address: string): Promise<string | null> {
  for (let i = 0; i < 20; i++) {
    const found = await page.request
      .get(`${MAIL_API}/api/v1/search?query=${encodeURIComponent(`to:"${address}"`)}`)
      .then((r) => r.json())
      .catch(() => null)
    const id = found?.messages?.[0]?.ID
    if (id) {
      const msg = await page.request.get(`${MAIL_API}/api/v1/message/${id}`).then((r) => r.json())
      return `${msg.Text ?? ''}\n${msg.HTML ?? ''}`
    }
    await page.waitForTimeout(500)
  }
  return null
}

/**
 * Opens the link of a fresh verification e-mail: asks for one for an unused
 * account of the pool (a used account is verified and gets no e-mail) and
 * opens its /verify-email link on the web under test.
 */
let nextVerify = 0
async function openVerificationLink(page: Page) {
  if (!MAIL_API) throw new Error('E2E_MAIL_API is not set: this state needs a mail catcher')
  for (let tries = 0; tries < 6; tries++) {
    // Each worker takes its own slice of the pool, one address per try: two
    // workers never open the same link.
    const slice = Math.floor(MAIL_VERIFY_POOL / 4)
    const address = `mail-verify-${1 + (test.info().workerIndex % 4) * slice + (nextVerify++ % slice)}@example.com`
    // Sent by the page itself, as the sign-in page does: same origin, through the web.
    const sent = await page.evaluate(async (email) => {
      const r = await fetch('/api/v1/auth/resend-verification', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email }),
      })
      return `${r.status} ${(await r.text()).slice(0, 200)}`
    }, address)
    console.log(`[matrix] resend-verification ${address}: ${sent}`)
    const body = await mailTo(page, address)
    // The text part writes a link as "Label (URL)": the brackets end the URL.
    const link = body?.match(/https?:\/\/[^\s"'<>()]*\/verify-email[^\s"'<>()]*/)?.[0]
    if (!link) continue
    const u = new URL(link.replace(/&amp;/g, '&'))
    await page.goto('about:blank')
    await page.goto(u.pathname + u.search + u.hash)
    return
  }
  throw new Error('no verification e-mail arrived')
}

/**
 * Entry-page states the matrix opens beside the bare route, so a link page is
 * checked in its real states and not only as "invalid link" (MVP v2 batch 9).
 * The key is a LAYOUT_ROUTES entry (`/reset-password@form`); `path` is the
 * page opened and `act` what a person does on it before the checks. The acts
 * only fill a form with values the server refuses: nothing is bypassed.
 * `as` names another seeded account (web/e2e/ci/seed.sh) the page is opened
 * by, in a context of its own: the page then shows that account's state
 * (an organization picker, an invitation to accept). A path or account that
 * needs a seed value the stack did not print is left out: the route skips.
 */
type RouteState = {
  path: string
  act?: (page: Page) => Promise<void>
  as?: () => { email: string; password: string } | null
  /**
   * The overlay `act` opens (a dialog or sheet selector): the checks run in
   * it and the picture is the window, as for the matrix overlays. When the
   * act opened none (a page without that editor), the variant reads
   * "no such overlay" instead of measuring the page under it.
   */
  layer?: string
}

/** The editor dialog a settings row opens: its button carries `data-editor`. */
const EDITOR_LAYER = '[role=dialog]'

function editorStates(route: string, editors: string[]): Record<string, RouteState> {
  return Object.fromEntries(
    editors.map((editor) => [
      `${route}@${editor}`,
      {
        path: route,
        layer: EDITOR_LAYER,
        act: async (page: Page) => {
          await page.locator(`main [data-editor="${editor}"]`).first().click({ timeout: 15_000 })
          await page.locator(`${EDITOR_LAYER}:visible`).first().waitFor({ timeout: 10_000 })
          // Past its open animation.
          await page.waitForTimeout(400)
        },
      },
    ])
  )
}

const account = (prefix: string) => () => {
  const email = process.env[`${prefix}_EMAIL`]
  const password = process.env[`${prefix}_PASSWORD`]
  return email && password ? { email, password } : null
}

/**
 * Signs `page` in as another account through the form and stays wherever the
 * sign-in lands (an account of two organizations stops at the picker).
 */
export async function signInAs(page: Page, who: { email: string; password: string }) {
  // A loaded build box can take the sign-in past submitSignIn's 30 s: the
  // form is filled and sent once more before the test gives up.
  for (let attempt = 1; ; attempt++) {
    await page.goto('/login', { timeout: 60_000 })
    await page.waitForLoadState('networkidle').catch(() => {})
    if (!new URL(page.url()).pathname.startsWith('/login')) return
    await page.locator('main input[name="email"]').fill(who.email)
    await page.locator('main input[name="password"]').fill(who.password)
    try {
      await submitSignIn(page, (url) => !url.pathname.startsWith('/login'))
      return
    } catch (e) {
      if (attempt >= 2) throw e
    }
  }
}

export const ROUTE_STATES: Record<string, RouteState> = {
  // An account of two organizations after its password: the organization
  // picker, and "new organization" from it (both need the picker's cookie
  // and no organization chosen yet).
  '/select-tenant': { path: '/select-tenant', as: account('E2E_SWITCH') },
  '/onboarding/create-team': { path: '/onboarding/create-team', as: account('E2E_SWITCH') },
  // An invitation link, opened by the invited account (it has an
  // organization of its own): the invitation to accept. The old path form
  // /invitations/<token> only redirects to this fragment form.
  '/invitations/[token]': {
    get path() {
      const token = process.env.E2E_INVITEE_TOKEN
      return token ? `/invitations#token=${encodeURIComponent(token)}` : '/invitations/[token]'
    },
    as: account('E2E_INVITEE'),
  },
  // A pending write an AI application asked for: Approve and Deny. Opened
  // when the stack's seed made one for the owner and printed its id.
  '/mcp/confirm/[id]': {
    get path() {
      const id = process.env.E2E_MCP_CONFIRM_ID
      return id ? `/mcp/confirm/${encodeURIComponent(id)}` : '/mcp/confirm/[id]'
    },
  },
  // The dashboard's editor (Customize): its previews stand as the widgets
  // will on the dashboard, so the hollowCard check covers it too.
  '/@customize': {
    path: '/?customize=1',
    act: async (page) => {
      await page
        .locator('main [data-testid="editor-grid"]')
        .waitFor({ state: 'visible', timeout: 20_000 })
      await page.waitForLoadState('networkidle').catch(() => {})
    },
  },
  // Wrong credentials of an account that does not exist: the error banner.
  '/login@error': {
    path: '/login',
    act: async (page) => {
      await page.locator('main input[name="email"]').fill('nobody@example.com')
      await page.locator('main input[name="password"]').fill('Not-the-password-1')
      await submit(page)
      await shown(page, 'main [role="alert"]')
    },
  },
  // An invitation link opens the sign-up form even when open sign-up is off.
  '/register@invite': { path: '/register?returnTo=/invitations/example' },
  // After the request for a seeded account: the "check your email" state
  // (on a stack with a mail catcher, see MAIL_API).
  '/forgot-password@sent': {
    path: '/forgot-password',
    act: async (page) => {
      await page.locator('main input[name="email"]').fill('mail-reset@example.com')
      await submit(page)
      await page
        .locator('main input[name="email"]')
        .waitFor({ state: 'detached', timeout: 15_000 })
        .catch(() => {})
    },
  },
  // A link with a token: the new-password form.
  '/reset-password@form': { path: '/reset-password#token=synthetic-reset-token' },
  // The same form sent with a token the server does not know: expired link.
  '/reset-password@expired': {
    path: '/reset-password#token=synthetic-reset-token',
    act: async (page) => {
      await page.locator('main input[name="password"]').fill('Correct-Horse-Battery-9')
      await page.locator('main input[name="confirmPassword"]').fill('Correct-Horse-Battery-9')
      await submit(page)
      await shown(page, 'main [role="alert"]')
    },
  },
  // The link of a real verification e-mail: the "verified" state.
  '/verify-email@verified': {
    path: '/verify-email',
    act: async (page) => {
      await openVerificationLink(page)
      await page
        .locator('main [role="status"], main [role="alert"]')
        .first()
        .waitFor({ timeout: 15_000 })
        .catch(() => {})
    },
  },
  // A code the server does not know: the invalid-code banner.
  '/oauth/device@invalid': {
    path: '/oauth/device',
    act: async (page) => {
      await page.locator('#device-user-code').fill('BCDF-GHJK')
      await submit(page)
      await shown(page, 'main [role="alert"]')
    },
  },
  // A page tab the bare route does not open: /sensors starts on its sensors
  // list, the scan zones (their list and the coverage card) are a tab.
  '/sensors@zones': { path: '/sensors?tab=zones' },
  // A pentest campaign's Checklist tab (the seed records passed, failed, N/A
  // and untested results on its OWASP Top 10 checklist).
  '/campaigns/[id]@checklist': { path: '/campaigns/[id]?view=checklist' },
  // A list in Query mode: the search field is the query editor, one line
  // (`@query`) and expanded (`@query-open`), the state most of a filter
  // edit is written in.
  ...queryStates('/findings'),
  ...queryStates('/assets'),
  ...queryStates('/scans'),
  // Settings > Approvals: each approval type's editor, opened from its row,
  // and the page with lowered protections waiting (its data in ROUTE_DATA of
  // helpers/layout-breaks.ts).
  ...editorStates('/settings/approvals', [
    'false-positives',
    'accepted-risks',
    'suppression-rules',
    'approvers',
    'deadlines',
    'backup-contact',
  ]),
  '/settings/approvals@waiting': { path: '/settings/approvals' },
  // A text of its own applied on top of the view (the view then reads as
  // changed: Modified and the Save view menu join the title row), then the
  // editor expanded: the state a filter edit is left in.
  // The asset list with its Labels column on (off by default): the owner's
  // report of 2026-11-30 (chips stacked, cut, "Add label" on its own line).
  // Searched to the seeded e2e assets: the long labels (seed-matrix.sh) and
  // the web services' facts are on the first rows.
  '/assets@labels': {
    path: '/assets?q=e2e',
    act: async (page) => {
      const display = page.locator('main').getByRole('button', { name: /^display/i })
      await display.first().waitFor({ state: 'visible', timeout: 20_000 })
      await display.first().click()
      const item = page.getByRole('menuitemcheckbox', { name: /^(Labels|Nhãn)$/ })
      if (await item.count()) await item.first().click()
      await page.keyboard.press('Escape')
    },
  },
  '/findings@query-applied': {
    path: '/findings?mode=query',
    act: async (page) => {
      const field = page.locator('main [data-slot="list-search-query"] [role="combobox"]')
      await field.first().waitFor({ state: 'visible', timeout: 20_000 })
      await page.waitForFunction(
        () =>
          !document.querySelector<HTMLInputElement>(
            'main [data-slot="list-search-query"] [role="combobox"]'
          )?.disabled,
        undefined,
        { timeout: 20_000 }
      )
      const before = page.url()
      await field.first().fill('practice!=compliance state=open severity>=medium')
      // The run button (Enter would take an open suggestion first).
      await page.locator('main [data-slot="query-apply"]').first().click()
      await page.waitForURL((u) => u.toString() !== before, { timeout: 15_000 })
      await expandQueryEditor(page)
    },
  },
}

/**
 * Opens the query editor's expanded form: the expand button in the field
 * from 768 px, or the field's "More" menu on a phone (help, then expand). The
 * focus leaves the editor after, so the checks see the page and not the
 * suggestion list.
 */
async function expandQueryEditor(page: Page) {
  const controls = page.locator('main [data-slot="query-field-controls"]').first()
  await controls.waitFor({ state: 'visible', timeout: 15_000 })
  const expand = controls.locator('button[aria-pressed]')
  if (await expand.isVisible()) await expand.click()
  else {
    // The More menu's trigger: the only popup button drawn on a phone (help
    // and expand are inside that menu there).
    await controls.locator('button[aria-haspopup]:visible').first().click()
    await page
      .locator('[data-slot="action-sheet-row"], [role="menuitem"]')
      .nth(1)
      .click({ timeout: 5_000 })
  }
  await page
    .locator('main [data-slot="query-editor-expanded"] textarea')
    .waitFor({ state: 'visible', timeout: 5_000 })
  // Past its open animation.
  await page.waitForTimeout(400)
  await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur())
}

function queryStates(route: string): Record<string, RouteState> {
  const path = `${route}?mode=query`
  return {
    [`${route}@query`]: { path },
    [`${route}@query-open`]: { path, act: expandQueryEditor },
  }
}

/** The page a matrix route opens: its state's path, or the route itself. */
export const statePath = (route: string) => ROUTE_STATES[route]?.path ?? route

/**
 * The path a page must be on after opening `url`, the address resolveRoute
 * produced (`/assets/01a2…`, not the `/assets/[id]` template): no query, no
 * fragment, encoded the way the browser reports `location.pathname`.
 */
export function openedPath(url: string): string {
  return new URL(url, 'http://opened.invalid').pathname
}

/** Whether a matrix route (or state) is a signed-out page. */
export const isSignedOutRoute = (route: string) =>
  AUTH_ROUTES.includes(statePath(route).split(/[?#]/)[0])

/** Widths that also get the empty and one-row data and the main overlays. */
export const OVERLAY_WIDTHS = [390, 1440]

/**
 * Widths that also open a list row's quick-view sheet (overlay `detail`)
 * with the sidebar expanded: a tablet in landscape, where the sheet covers
 * most of a narrow list (owner report 2026-11-24, the emerging-threat sheet).
 */
export const DETAIL_OVERLAY_WIDTHS = [1024]

export function matrixWidths(mode: string | undefined): { width: number; height: number }[] {
  if (mode === 'ci') return MATRIX_V2.filter((w) => MATRIX_CI.includes(w.width))
  const only = process.env.LAYOUT_WIDTHS?.split(',').map(Number).filter(Boolean)
  return only?.length ? MATRIX_V2.filter((w) => only.includes(w.width)) : MATRIX_V2
}

/**
 * List endpoints that give the first id of a detail route (`/findings/[id]`).
 * `own` takes the first row that is not a built-in one (`is_system` or
 * `is_system_template` true): a built-in scan workflow or pentest template
 * opens read-only, the organization's own copy is the page people edit.
 * The platform console's (web/console) lists are under /api/v1/admin.
 */
const DETAIL_LISTS: { prefix: string; list: string; key?: string; own?: boolean }[] = [
  { prefix: '/assets/groups/', list: '/api/v1/asset-groups?per_page=1' },
  { prefix: '/assets/', list: '/api/v1/assets?per_page=1' },
  { prefix: '/components/', list: '/api/v1/components?per_page=1' },
  { prefix: '/cycles/', list: '/api/v1/ctem-cycles?per_page=1' },
  { prefix: '/emerging-threats/', list: '/api/v1/emerging-threats?per_page=1' },
  { prefix: '/findings/', list: '/api/v1/findings?per_page=1' },
  { prefix: '/programs/', list: '/api/v1/programs?per_page=1' },
  { prefix: '/scans/workflows/', list: '/api/v1/scan-workflows?per_page=100', own: true },
  { prefix: '/scans/', list: '/api/v1/scans?per_page=1' },
  { prefix: '/remediation/campaigns/', list: '/api/v1/remediation/campaigns?per_page=1' },
  { prefix: '/remediation/tasks/', list: '/api/v1/remediation/tasks?per_page=1' },
  { prefix: '/pentest/campaigns/', list: '/api/v1/pentest/campaigns?per_page=1' },
  { prefix: '/pentest/findings/', list: '/api/v1/pentest/findings?per_page=1' },
  {
    prefix: '/settings/integrations/import-mappings/',
    list: '/api/v1/import-mappings?per_page=1',
  },
  {
    prefix: '/settings/integrations/ticketing/mappings/',
    list: '/api/v1/integrations/ticket-mappings?per_page=1',
  },
  {
    prefix: '/settings/pentest/templates/',
    list: '/api/v1/pentest/templates?per_page=100',
    own: true,
  },
  {
    prefix: '/vulnerabilities/',
    list: '/api/v1/vulnerability-exposures?per_page=1',
    key: 'cve_id',
  },
  // Platform console.
  { prefix: '/users/', list: '/api/v1/admin/platform-users?per_page=1' },
  { prefix: '/organizations/', list: '/api/v1/admin/tenants?per_page=1' },
]

const PLACEHOLDER = /\[[a-z]+\]|\{[a-z]+\}/i

/** Replaces `[id]` (or `{id}`, `[cve]`) with the first row's id; null when there is none. */
export async function resolveRoute(page: Page, route: string): Promise<string | null> {
  if (!PLACEHOLDER.test(route)) return route
  const at = route.search(PLACEHOLDER)
  const head = route.slice(0, at)
  const src = DETAIL_LISTS.find((d) => head === d.prefix)
  if (!src) return null
  await page.goto('/', { timeout: 60_000 }).catch(() => {})
  const id = await page.evaluate(
    async ({ url, field, own }) => {
      const res = await fetch(url, { credentials: 'same-origin' })
      if (!res.ok) return null
      const body = await res.json()
      const rows = body.data ?? body.items ?? body
      if (!Array.isArray(rows)) return null
      const row = own ? rows.find((r) => r && !r.is_system && !r.is_system_template) : rows[0]
      return row?.[field] ? String(row[field]) : null
    },
    { url: src.list, field: src.key ?? 'id', own: !!src.own }
  )
  return id ? route.replace(PLACEHOLDER, encodeURIComponent(id)) : null
}

/** Folder name for a route: `/findings/[id]` -> `findings-id`, `/` -> `home`. */
export const routeSlug = (route: string) =>
  route.replace(/\W+/g, '-').replace(/^-|-$/g, '') || 'home'

/**
 * `emptyTail`, measured on the window as the full-page picture takes it: the
 * document height against the bottom of the last visible content (text,
 * media, controls, painted boxes, cut to any box that clips them). A page
 * shorter than `windowHeight` never fails.
 */
export async function findEmptyTail(page: Page, windowHeight: number): Promise<string[]> {
  return page.evaluate((windowHeight) => {
    const docHeight = document.documentElement.scrollHeight
    let bottom = 0
    const walk = (el: Element, clip: number) => {
      const s = getComputedStyle(el)
      if (s.display === 'none' || s.visibility === 'hidden') return
      const r = el.getBoundingClientRect()
      const end = r.bottom + window.scrollY
      // A box as tall as the page (the shell, a page wrapper) paints its
      // background behind everything: it is not content.
      const filler = r.height >= docHeight * 0.9
      const paints =
        /^(IMG|svg|CANVAS|VIDEO|INPUT|TEXTAREA|SELECT|BUTTON)$/.test(el.tagName) ||
        Array.from(el.childNodes).some((n) => n.nodeType === 3 && n.textContent!.trim()) ||
        (!filler &&
          (!/rgba\(0, 0, 0, 0\)|transparent/.test(s.backgroundColor) ||
            parseFloat(s.borderBottomWidth) > 0))
      if (paints && r.width >= 2 && r.height >= 2) bottom = Math.max(bottom, Math.min(end, clip))
      const inner = s.overflowY === 'visible' ? clip : Math.min(clip, end)
      for (const c of el.children) walk(c, inner)
    }
    // The page's own content: the shell's sidebar runs the window's height.
    const root = document.querySelector('#content') ?? document.body
    for (const c of root.children) walk(c, Infinity)
    if (docHeight <= Math.max(windowHeight, bottom * 1.5)) return []
    return [
      `the page is ${docHeight}px tall, its last visible content ends at ${Math.round(bottom)}px`,
    ]
  }, windowHeight)
}

/** Runs the v2 detectors on the page (scope: `main` or an overlay selector). */
/** The default desktop size, where `controlDeadRoom` measures controls and menus. */
export const CONTROL_DEAD_ROOM_WIDTH = 1440

/**
 * The menu half of `controlDeadRoom`: every open kit menu or select list
 * (`[data-slot=select-content]`, the dropdown and context menu contents)
 * wider than 1.6 times its widest item, where an item's width is what it
 * paints (text, icons, a shortcut) with the kit gaps and its own padding,
 * plus the menu's padding and border. A menu as wide as its trigger (a form
 * field's list) is judged by its trigger instead. A heading or hint line
 * (`[data-slot$=menu-label]`) counts as an item: it may set the width.
 */
export async function findMenuDeadRoom(page: Page, trigger = ''): Promise<string[]> {
  return page.evaluate((trigger) => {
    const out: string[] = []
    const MENUS =
      '[data-slot="select-content"], [data-slot="dropdown-menu-content"], [data-slot="dropdown-menu-sub-content"], [data-slot="context-menu-content"]'
    const ITEMS =
      '[role=menuitem], [role=menuitemcheckbox], [role=menuitemradio], [role=option], [data-slot$="menu-label"]'
    const pad = (el: Element) => {
      const s = getComputedStyle(el)
      return (
        parseFloat(s.paddingLeft) +
        parseFloat(s.paddingRight) +
        parseFloat(s.borderLeftWidth) +
        parseFloat(s.borderRightWidth)
      )
    }
    // An item whose text wraps fills the menu by definition: its natural
    // width is past the menu's, so it counts as its whole box.
    let wrapped = false
    const pieces = (el: Element) => {
      const spans: { left: number; right: number }[] = []
      const rg = document.createRange()
      const walk = (e: Element) => {
        const s = getComputedStyle(e)
        if (s.display === 'none' || s.visibility === 'hidden') return
        if (/^(svg|IMG)$/.test(e.tagName)) {
          const r = e.getBoundingClientRect()
          if (r.width >= 1) spans.push({ left: r.left, right: r.right })
          return
        }
        for (const n of Array.from(e.childNodes)) {
          if (n.nodeType === 3 && (n.textContent ?? '').trim()) {
            rg.selectNodeContents(n)
            const rects = Array.from(rg.getClientRects()).filter((b) => b.width >= 1)
            if (new Set(rects.map((b) => Math.round(b.top))).size > 1) wrapped = true
            for (const b of rects) spans.push({ left: b.left, right: b.right })
          } else if (n.nodeType === 1) walk(n as Element)
        }
      }
      walk(el)
      spans.sort((a, b) => a.left - b.left)
      const merged: { left: number; right: number }[] = []
      for (const sp of spans) {
        const last = merged[merged.length - 1]
        if (last && sp.left <= last.right + 0.5) last.right = Math.max(last.right, sp.right)
        else merged.push({ ...sp })
      }
      return merged
    }
    for (const menu of Array.from(document.querySelectorAll(MENUS))) {
      const mr = menu.getBoundingClientRect()
      if (mr.width < 1 || mr.height < 1) continue
      // A picker with a search field keeps its width while the list filters.
      if (menu.querySelector('input')) continue
      const items = Array.from(menu.querySelectorAll(ITEMS)).filter(
        (i) => i.closest(MENUS) === menu
      )
      if (!items.length) continue
      // The scroll box between the menu and its items (a select's viewport).
      const box =
        items[0].parentElement && items[0].parentElement !== menu ? items[0].parentElement : null
      const frame = pad(menu) + (box ? pad(box) : 0)
      const widest = Math.max(
        ...items.map((i) => {
          wrapped = false
          const ps = pieces(i)
          if (wrapped) return i.getBoundingClientRect().width
          const used = ps.reduce((a, sp) => a + sp.right - sp.left, 0)
          const gap = Math.max(8, parseFloat(getComputedStyle(i).columnGap) || 0)
          return used + gap * Math.max(0, ps.length - 1) + pad(i)
        })
      )
      const need = widest + frame
      // A line of text that wraps anywhere in the menu (an explanation
      // paragraph above the items, a hint under one) fills its width.
      const tw0 = document.createTreeWalker(menu, NodeFilter.SHOW_TEXT)
      const rg = document.createRange()
      let fills = false
      for (let n = tw0.nextNode(); n && !fills; n = tw0.nextNode()) {
        if (!(n.textContent ?? '').trim()) continue
        rg.selectNodeContents(n)
        const tops = Array.from(rg.getClientRects())
          .filter((b) => b.width >= 1)
          .map((b) => Math.round(b.top))
        if (new Set(tops).size > 1) fills = true
      }
      if (fills) continue
      const id = menu.getAttribute('id')
      const opener = id ? document.querySelector(`[aria-controls="${CSS.escape(id)}"]`) : null
      const tw = opener?.getBoundingClientRect().width ?? 0
      if (tw && Math.abs(mr.width - tw) <= 2) continue
      if (mr.width > need * 1.6)
        out.push(
          `menu of "${trigger || (opener?.getAttribute('aria-label') ?? opener?.textContent ?? '').trim().slice(0, 30)}" ${Math.round(mr.width)}px for a ${Math.round(need)}px widest item`
        )
    }
    return out
  }, trigger)
}

/**
 * Opens each select and menu trigger of the page's main region in turn (at
 * most `limit`), measures the open list with `findMenuDeadRoom`, and closes
 * it with Escape. Run on the page itself (no overlay open), at
 * CONTROL_DEAD_ROOM_WIDTH. A trigger that does not open a kit menu is skipped.
 */
export async function probeMenuDeadRoom(page: Page, limit = 8): Promise<string[]> {
  const out: string[] = []
  const triggers = page.locator(
    'main [data-slot="select-trigger"]:visible, main button[aria-haspopup="menu"]:visible'
  )
  const n = Math.min(await triggers.count().catch(() => 0), limit)
  for (let i = 0; i < n; i++) {
    const t = triggers.nth(i)
    if (!(await t.isEnabled().catch(() => false))) continue
    const name = (
      (await t.getAttribute('aria-label').catch(() => null)) ??
      (await t.innerText().catch(() => ''))
    )
      .trim()
      .slice(0, 30)
    const opened = await t
      .click({ timeout: 3_000 })
      .then(() => true)
      .catch(() => false)
    if (!opened) continue
    const menu = page.locator('[data-slot="select-content"], [data-slot="dropdown-menu-content"]')
    if (
      await menu
        .first()
        .isVisible({ timeout: 2_000 })
        .catch(() => false)
    ) {
      // Let the open animation (zoom-in-95) finish before measuring.
      await page.waitForTimeout(250)
      out.push(...(await findMenuDeadRoom(page, name)))
    }
    await page.keyboard.press('Escape').catch(() => {})
    await menu
      .first()
      .waitFor({ state: 'hidden', timeout: 2_000 })
      .catch(() => {})
  }
  return [...new Set(out)]
}

export async function findMatrixBreaks(
  page: Page,
  { scope = 'main' }: { scope?: string } = {}
): Promise<MatrixBreaks> {
  const found = await page.evaluate(async (scope) => {
    const out = {
      pastPanel: [] as string[],
      cutText: [] as string[],
      wastedRow: [] as string[],
      duplicateAction: [] as string[],
      wideStretch: [] as string[],
      joined: [] as string[],
      emptyTail: [] as string[],
      cutMeaning: [] as string[],
      hollowCard: [] as string[],
      underPinned: [] as string[],
      deadSpace: [] as string[],
      floatingAction: [] as string[],
      tallControl: [] as string[],
      pastEdge: [] as string[],
      // Filled by the matrix run (probeRowMix with fonts, helpers/page-anatomy.ts).
      sizeMismatch: [] as string[],
      cellCrowd: [] as string[],
      repeatedRows: [] as string[],
      cardPerRow: [] as string[],
      rowWrap: [] as string[],
      chipCut: [] as string[],
      chipOnlyOverflow: [] as string[],
      columnDeadRoom: [] as string[],
      cellClip: [] as string[],
      needlessTruncation: [] as string[],
      cutBesideName: [] as string[],
      headerAlign: [] as string[],
      unfilledPlaceholder: [] as string[],
      phoneTable: [] as string[],
      headerTextAction: [] as string[],
      tileAtRest: [] as string[],
      zeroCaption: [] as string[],
      rawValue: [] as string[],
      barePronoun: [] as string[],
      dottedLink: [] as string[],
      titleCutByBadge: [] as string[],
      switchLabelGap: [] as string[],
      tokenDeadRoom: [] as string[],
      sheetToken: [] as string[],
      tokenTwice: [] as string[],
      stripNoCue: [] as string[],
      bareCounts: [] as string[],
      toolbarFields: [] as string[],
      unlabelledField: [] as string[],
      controlDeadRoom: [] as string[],
      pageDeadRoom: [] as string[],
      edgeDisagree: [] as string[],
      noticeOffColumn: [] as string[],
      frameEdges: [] as string[],
      narrowCanvas: [] as string[],
      narrowTable: [] as string[],
    }
    const roots = Array.from(document.querySelectorAll(scope))
    if (!roots.length) return out
    const vw = document.documentElement.clientWidth
    const short = (s: string | null | undefined, n = 40) =>
      (s ?? '').replace(/\s+/g, ' ').trim().slice(0, n)
    const hidden = (el: Element): boolean => {
      for (let a: Element | null = el; a; a = a.parentElement) {
        const cs = getComputedStyle(a)
        if (cs.display === 'none' || cs.visibility === 'hidden' || cs.opacity === '0') return true
        if (a.getAttribute('aria-hidden') === 'true') return true
        const r = a.getBoundingClientRect()
        // Visually hidden (sr-only): a 1 px box that clips its content.
        if ((r.width <= 1 || r.height <= 1) && /hidden|clip/.test(cs.overflowX + cs.overflowY))
          return true
        if (cs.clip !== 'auto' && cs.clip !== '') return true
      }
      return false
    }
    const shown = (el: Element) => {
      const r = el.getBoundingClientRect()
      return r.width >= 1 && r.height >= 1 && !hidden(el)
    }
    const nameOf = (el: Element) =>
      short(
        el.getAttribute('aria-label') ||
          el.textContent ||
          el.getAttribute('title') ||
          el.getAttribute('placeholder'),
        30
      )
    const CONTROL =
      'button,a[href],[role=button],[role=tab],[role=combobox],[role=link],[role=switch],[role=checkbox],input:not([type=hidden]),select,textarea'
    const tracks = (el: Element) => {
      const cs = getComputedStyle(el)
      if (!/grid/.test(cs.display)) return 0
      return cs.gridTemplateColumns.split(' ').filter((t) => /px$/.test(t)).length
    }
    const isScroller = (el: Element) =>
      /auto|scroll|hidden|clip/.test(getComputedStyle(el).overflowX)
    const isRail = (el: Element) =>
      el.tagName === 'ASIDE' || /rail|sidebar/.test(el.getAttribute('data-slot') ?? '')

    // ---- pastPanel: a control past the column, rail or frame that holds it.
    // The container is the nearest grid column (a child of a grid with two
    // tracks or more), aside/rail, or overflow frame. A negative start margin
    // (a ghost button aligned to its text) may sit up to 12 px past the start.
    for (const root of roots) {
      for (const c of Array.from(root.querySelectorAll(CONTROL))) {
        const outer = c.parentElement?.closest(CONTROL)
        if (outer && root.contains(outer)) continue
        // A zoomable canvas (React Flow) draws its nodes at the zoom a person
        // picks, past its pane by design: not page layout.
        if (c.closest('.react-flow, [data-layout-canvas]')) continue
        if (!shown(c)) continue
        const r = c.getBoundingClientRect()
        let box: Element | null = null
        let what = ''
        for (let a = c.parentElement; a && a !== document.body; a = a.parentElement) {
          // A display:contents box has no box of its own (0 x 0): not a frame.
          if (getComputedStyle(a).display === 'contents') continue
          if (isScroller(a)) {
            box = a
            what = 'frame'
            break
          }
          if (isRail(a)) {
            box = a
            what = 'rail'
            break
          }
          if (a.parentElement && tracks(a.parentElement) >= 2) {
            box = a
            what = 'column'
            break
          }
        }
        if (!box) continue
        const b = box.getBoundingClientRect()
        // A control wholly past a scroller's edge (a table column out of view)
        // is reachable by scrolling; a cut one is the clipped check's (and
        // cutText's) business. Here: a control drawn past its box.
        if (what === 'frame' && /auto|scroll/.test(getComputedStyle(box).overflowX)) continue
        const end = Math.round(r.right - b.right)
        const start = Math.round(b.left - r.left)
        if (end > 2 || start > 12) {
          out.pastPanel.push(
            `control past its ${what} by ${Math.max(end, start)}px: "${nameOf(c)}" (${Math.round(r.width)}px in ${Math.round(b.width)}px)`
          )
        }
      }
    }

    // ---- cutText: a text cut by the frame around it (overflow clip, hidden,
    // or a table scroller) as the page opens, with no ellipsis to say so:
    // "Apr 29, 2026, overd" at the edge of a table at 1024 px.
    const ellipsisOn = (from: Element, to: Element) => {
      for (let a: Element | null = from; a; a = a.parentElement) {
        const cs = getComputedStyle(a)
        if (
          (cs.textOverflow === 'ellipsis' && !/flex|grid/.test(cs.display)) ||
          (/\d/.test(cs.webkitLineClamp) && /-webkit-(inline-)?box/.test(cs.display))
        )
          return true
        if (a === to) break
      }
      return false
    }
    const frameOf = (el: Element) => {
      for (let a = el.parentElement; a && a !== document.documentElement; a = a.parentElement) {
        if (isScroller(a) && a.getBoundingClientRect().width > 0) return a
      }
      return null
    }
    const seenText = new Set<string>()
    for (const root of roots) {
      const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT)
      for (let n = w.nextNode(); n; n = w.nextNode()) {
        const host = n.parentElement
        if (!host || !(n.textContent ?? '').trim() || hidden(host)) continue
        const frame = host === root ? null : isScroller(host) ? host : frameOf(host)
        if (!frame) continue
        const f = frame.getBoundingClientRect()
        const rg = document.createRange()
        rg.selectNodeContents(n)
        const boxes = Array.from(rg.getClientRects()).filter((b) => b.width > 1)
        const cutRight = boxes.some((b) => b.right > f.right + 1 && b.left < f.right - 1)
        const cutLeft = boxes.some((b) => b.left < f.left - 1 && b.right > f.left + 1)
        if ((!cutRight && !cutLeft) || ellipsisOn(host, frame)) continue
        // The shared page tab strip is one swipe row (owner 2026-11-21): a
        // label past its edge is by design when the strip really scrolls and
        // fades that edge. Like the sideways-scroller exemption in
        // text-breaks.ts, a strip that does not scroll, or a cut edge with no
        // fade, is still reported.
        const strip = frame.closest<HTMLElement>('[data-tab-strip]')
        if (
          strip &&
          /auto|scroll/.test(getComputedStyle(strip).overflowX) &&
          strip.scrollWidth > strip.clientWidth + 1
        ) {
          const rtl = getComputedStyle(strip).direction === 'rtl'
          const ds = strip.dataset
          const fadeRight = (rtl ? ds.fadeStart : ds.fadeEnd) === 'true'
          const fadeLeft = (rtl ? ds.fadeEnd : ds.fadeStart) === 'true'
          if ((!cutRight || fadeRight) && (!cutLeft || fadeLeft)) continue
        }
        const line = `text cut at a frame edge, no ellipsis: "${short(n.textContent)}"`
        if (!seenText.has(line)) out.cutText.push(line)
        seenText.add(line)
      }
    }

    // ---- wastedRow: rows between the page's tabs (or header) and the first
    // data row (or, with no rows, the first content block: the empty state).
    // With more than one such row, a row is wasted when it holds no field and
    // at most one small control beside its text: "Updated ...", "Top 5 of 40",
    // a caption with a lone Refresh button.
    for (const root of roots) {
      const rr = root.getBoundingClientRect()
      const anchorsAll = Array.from(
        // An overlay's title block (title and its one-line description) is
        // its header, not a wasted row.
        root.querySelectorAll(
          '[role=tablist], [data-slot="page-header"], [data-slot="entry-header"], h1, [data-slot="dialog-header"], [data-slot="sheet-header"], [data-slot="drawer-header"], [data-slot="detail-header"]'
        )
      ).filter(shown)
      let first: Element | undefined = Array.from(
        root.querySelectorAll(
          'tbody tr, [data-phone-card], [role=row]:not(:has([role=columnheader]))'
        )
      ).find(shown)
      // A grouped list drawn as phone cards: its group headers sit between
      // the cards, inside the cards' frame, so the list is that frame (the
      // parent of the groups), not the rows of the first group.
      let list: Element | null = first
        ? (first.closest('table, [role=table], [role=grid], ul, ol') ??
          first.closest('[role=group]:has(> [data-slot="row-group-header"])')?.parentElement ??
          first.parentElement)
        : null
      // An overlay without a list is a form: its labels and notes are not
      // rows of a list's toolbar.
      if (
        !first &&
        root.closest('[role=dialog], [data-slot="sheet-content"], [data-slot="drawer-content"]')
      )
        continue
      if (!first) {
        const below = anchorsAll.length
          ? Math.max(...anchorsAll.map((a) => a.getBoundingClientRect().bottom))
          : rr.top
        first = Array.from(root.querySelectorAll('*'))
          .filter((el) => {
            if (!shown(el)) return false
            const r = el.getBoundingClientRect()
            return r.top > below + 4 && r.height >= 120 && r.width >= rr.width * 0.6
          })
          .sort((x, y) => x.getBoundingClientRect().top - y.getBoundingClientRect().top)[0]
        list = first ?? null
      }
      if (!first || !list) continue
      const firstEl: Element = first
      const listEl: Element = list
      const fr = first.getBoundingClientRect()
      const lr = list.getBoundingClientRect()
      const anchors = anchorsAll.filter((a) => a.getBoundingClientRect().bottom <= fr.top)
      let top = anchors.length
        ? Math.max(...anchors.map((a) => a.getBoundingClientRect().bottom))
        : rr.top
      // In an overlay (a detail sheet of stacked sections), only the list's
      // own section counts: text under another section heading (Stages,
      // Timeline) above the list's heading belongs to that section, not to
      // the list's toolbar.
      if (
        root.closest('[role=dialog], [data-slot="sheet-content"], [data-slot="drawer-content"]')
      ) {
        const own = Array.from(root.querySelectorAll('h2, h3, h4, h5, h6, [role=heading]'))
          .filter(
            (h) =>
              shown(h) &&
              !h.closest(
                '[data-slot="dialog-header"], [data-slot="sheet-header"], [data-slot="drawer-header"], [data-slot="detail-header"]'
              ) &&
              h.getBoundingClientRect().bottom <= fr.top + 1
          )
          .map((h) => h.getBoundingClientRect().top)
        if (own.length) top = Math.max(top, Math.max(...own) - 1)
      }
      // Facts are content, not toolbar rows: a label and its value in a
      // MetaLine (two items or more, or one MetaItem "Label value"), a <dl>
      // fact grid, and a bordered fact card (the entry page's organization
      // card, a detail page's summary card). A card that holds the list or the
      // page's header is the page's frame, a card with fields is a form, and a
      // notice (alert, status, entry banner) is a notice row: none of them
      // makes its lines facts.
      const factCache = new Map<Element, boolean>()
      const isFactCard = (box: Element): boolean => {
        if (factCache.has(box)) return factCache.get(box)!
        const cs = getComputedStyle(box)
        const bordered =
          box.getAttribute('data-slot') === 'card' ||
          (['Top', 'Right', 'Bottom', 'Left'] as const).every(
            (side) => parseFloat(cs[`border${side}Width`]) > 0
          )
        let fact = false
        if (bordered && !box.contains(listEl) && !box.contains(firstEl)) {
          const b = box.getBoundingClientRect()
          const notice = box.matches(
            '[role=alert], [role=status], [role=note], [data-slot="alert"], [data-slot="entry-banner"], [data-slot*="callout"]'
          )
          const framesHeader = anchorsAll.some((a) => box.contains(a))
          // A panel with fields (a settings or notification form) is a tool,
          // not a card of facts.
          const form = !!box.querySelector(
            'input:not([type=hidden]), select, textarea, [role=combobox], [role=switch]'
          )
          // Two lines of text or more: a bordered chip or badge is not a card.
          const lines = new Set<number>()
          const tw = document.createTreeWalker(box, NodeFilter.SHOW_TEXT)
          for (let n = tw.nextNode(); n && lines.size < 2; n = tw.nextNode()) {
            if (!(n.textContent ?? '').trim() || !n.parentElement || hidden(n.parentElement))
              continue
            const rg = document.createRange()
            rg.selectNodeContents(n)
            const nr = rg.getBoundingClientRect()
            if (nr.height >= 1) lines.add(Math.round(nr.top / 4))
          }
          fact =
            !notice && !framesHeader && !form && b.width >= 120 && b.height >= 40 && lines.size >= 2
        }
        factCache.set(box, fact)
        return fact
      }
      const isFact = (el: Element): boolean => {
        const dl = el.closest('dl')
        if (dl && root.contains(dl) && dl.querySelector('dt') && dl.querySelector('dd')) return true
        const meta = el.closest('[data-slot="meta-line"]')
        if (meta && root.contains(meta)) {
          const parts = Array.from(meta.querySelectorAll('[data-slot="meta-line-item"]')).filter(
            shown
          )
          // MetaItem: the label as text, the value in the line's ink beside it.
          const keyValue = (p: Element) =>
            Array.from(p.childNodes).some(
              (k) => k.nodeType === 3 && (k.textContent ?? '').trim()
            ) && Array.from(p.children).some((k) => k.classList.contains('text-foreground'))
          if (parts.length >= 2 || parts.some(keyValue)) return true
        }
        for (let a: Element | null = el; a && a !== root && root.contains(a); a = a.parentElement)
          if (isFactCard(a)) return true
        return false
      }
      type Item = {
        r: DOMRect
        control: boolean
        field: boolean
        heading: boolean
        fact: boolean
        text: string
      }
      const items: Item[] = []
      for (const el of Array.from(root.querySelectorAll('*'))) {
        if (
          list.contains(el) ||
          el.closest(
            '[role=tablist], [data-slot="page-header"], [data-slot="entry-header"], [data-slot="dialog-header"], [data-slot="sheet-header"], [data-slot="drawer-header"], [data-slot="detail-header"]'
          )
        )
          continue
        const control = el.matches(CONTROL)
        const ownText = Array.from(el.childNodes).some(
          (k) => k.nodeType === 3 && (k.textContent ?? '').trim()
        )
        if (!control && !ownText) continue
        if (el.parentElement?.closest(CONTROL)) continue
        if (!shown(el)) continue
        // A text's own extent, not its block box: a paragraph is as wide as
        // its column, its words are not.
        let r = el.getBoundingClientRect()
        if (!control) {
          const rg = document.createRange()
          rg.selectNodeContents(el)
          r = rg.getBoundingClientRect()
        }
        if (r.top < top - 1 || r.bottom > fr.top + 1) continue
        if (r.right < lr.left || r.left > lr.right) continue
        items.push({
          r,
          control,
          field: el.matches('input, textarea, select, [role=combobox]'),
          heading: !!el.closest('h1, h2, h3, h4, h5, h6, [role=heading]'),
          fact: isFact(el),
          text: short(el.getAttribute('aria-label') || el.textContent, 60),
        })
      }
      items.sort((a, b) => a.r.top - b.r.top)
      const rows: Item[][] = []
      for (const it of items) {
        const mid = (it.r.top + it.r.bottom) / 2
        const row = rows.find((g) => g.some((o) => mid > o.r.top && mid < o.r.bottom))
        if (row) row.push(it)
        else rows.push([it])
      }
      if (rows.length < 2) continue
      for (const row of rows) {
        // A field, a heading, a fact or a paragraph (more than two lines) is content.
        if (row.some((o) => o.field || o.heading || o.fact || (!o.control && o.r.height > 44)))
          continue
        const controls = row.filter((o) => o.control)
        if (controls.length > 1) continue
        if (controls.length === 1 && controls[0].r.width >= lr.width * 0.4) continue
        out.wastedRow.push(
          `row of its own above the first ${list === first ? 'content' : 'data row'}: "${short(
            [...row]
              .sort((x, y) => x.r.left - y.r.left)
              .map((o) => o.text)
              .join(' | '),
            70
          )}"`
        )
      }
    }

    // ---- duplicateAction: primary buttons (kit default variant) with the
    // same name or the same link target.
    for (const root of roots) {
      const prim = Array.from(
        root.querySelectorAll('[data-slot="button"][data-variant="default"]')
      ).filter(shown)
      const byName = new Map<string, number>()
      const byHref = new Map<string, string[]>()
      for (const p of prim) {
        const n = nameOf(p).toLowerCase()
        if (n) byName.set(n, (byName.get(n) ?? 0) + 1)
        const h = p.getAttribute('href') ?? p.closest('a[href]')?.getAttribute('href')
        if (h && h !== '#') byHref.set(h, [...(byHref.get(h) ?? []), nameOf(p)])
      }
      for (const [n, k] of byName)
        if (k > 1) out.duplicateAction.push(`${k} primary buttons "${n}"`)
      for (const [h, names] of byHref) {
        if (names.length > 1 && new Set(names.map((x) => x.toLowerCase())).size > 1)
          out.duplicateAction.push(
            `${names.length} primary buttons to ${h}: "${names.join('", "')}"`
          )
      }
    }

    // ---- wideStretch: wide screens only.
    if (vw >= 1900) {
      for (const root of roots) {
        const fields = root.querySelectorAll(
          'input:not([type=checkbox]):not([type=radio]):not([type=hidden]):not([type=range]), textarea, select, [role=combobox]'
        )
        for (const f of Array.from(fields)) {
          if (!shown(f)) continue
          const w = f.getBoundingClientRect().width
          if (w > 960) out.wideStretch.push(`field ${Math.round(w)}px wide: "${nameOf(f)}"`)
        }
        const seen = new Set<Element>()
        const tw = document.createTreeWalker(root, NodeFilter.SHOW_TEXT)
        for (let n = tw.nextNode(); n; n = tw.nextNode()) {
          const host = n.parentElement
          if (!host || seen.has(host) || (n.textContent ?? '').trim().length < 40 || hidden(host))
            continue
          if (host.closest('table, pre, code, [role=grid]')) continue
          const rg = document.createRange()
          rg.selectNodeContents(n)
          const widest = Math.max(0, ...Array.from(rg.getClientRects()).map((b) => b.width))
          if (widest > 960) {
            seen.add(host)
            out.wideStretch.push(
              `text line ${Math.round(widest)}px wide: "${short(n.textContent)}"`
            )
          }
        }
        // A rail (narrow grid column, aside) far from the content beside it.
        const contentEdge = (col: Element, side: 'right' | 'left') => {
          let edge = side === 'right' ? -Infinity : Infinity
          const w = document.createTreeWalker(col, NodeFilter.SHOW_TEXT)
          for (let n = w.nextNode(); n; n = w.nextNode()) {
            if (!(n.textContent ?? '').trim() || !n.parentElement || hidden(n.parentElement))
              continue
            const rg = document.createRange()
            rg.selectNodeContents(n)
            for (const b of Array.from(rg.getClientRects())) {
              if (b.width < 1) continue
              edge = side === 'right' ? Math.max(edge, b.right) : Math.min(edge, b.left)
            }
          }
          for (const c of Array.from(col.querySelectorAll(CONTROL))) {
            if (!shown(c)) continue
            const b = c.getBoundingClientRect()
            edge = side === 'right' ? Math.max(edge, b.right) : Math.min(edge, b.left)
          }
          // Drawn content counts too: a chart, an image or a filled bar (the
          // dashboard's category bars run from the label to the value).
          for (const c of [col, ...Array.from(col.querySelectorAll('*'))]) {
            if (!shown(c)) continue
            const painted =
              c.matches('svg, img, canvas, [role=img], [role=progressbar], [role=meter]') ||
              // a filled leaf or a bar track (24 px high at most), not a card
              // or panel around other content
              ((c.children.length === 0 || c.getBoundingClientRect().height <= 24) &&
                !/^(transparent|rgba\(0, 0, 0, 0\))$/.test(getComputedStyle(c).backgroundColor))
            if (!painted) continue
            const b = c.getBoundingClientRect()
            if (b.width < 8 || b.height < 2) continue
            edge = side === 'right' ? Math.max(edge, b.right) : Math.min(edge, b.left)
          }
          return edge
        }
        for (const grid of Array.from(root.querySelectorAll('*'))) {
          if (tracks(grid) < 2 || !shown(grid)) continue
          // A grid in a capped frame (a settings form, 880 px at every desktop
          // width) is drawn the same at 1440 px as here: it did not stretch.
          // Only a grid wider than the 960 px field cap can push its rail away.
          if (grid.getBoundingClientRect().width <= 960) continue
          const kids = Array.from(grid.children).filter(shown)
          for (const rail of kids) {
            const rr = rail.getBoundingClientRect()
            if (rr.width > 480) continue
            // The nearest content on either side, from every column beside
            // the rail (a bar between a label and its value is content), and
            // only when one of them is the wide content column.
            let wide = false
            let left = -Infinity
            let right = Infinity
            for (const other of kids) {
              if (other === rail) continue
              const or = other.getBoundingClientRect()
              if (or.bottom <= rr.top || or.top >= rr.bottom) continue
              if (or.width >= rr.width * 1.5) wide = true
              if (or.right <= rr.left) left = Math.max(left, contentEdge(other, 'right'))
              else if (or.left >= rr.right) right = Math.min(right, contentEdge(other, 'left'))
            }
            if (!wide) continue
            const gap = Math.min(
              Number.isFinite(left) ? rr.left - left : Infinity,
              Number.isFinite(right) ? right - rr.right : Infinity
            )
            if (Number.isFinite(gap) && gap > 400)
              out.wideStretch.push(
                `rail ${Math.round(gap)}px from its content: "${short(rail.textContent, 30)}"`
              )
          }
        }
      }
    }
    // ---- joined: a field with a button beside it closer than the kit gap.
    // The pinned layer of an element: its nearest sticky or fixed box.
    const pinnedOf = (el: Element): Element | null => {
      for (let a: Element | null = el; a; a = a.parentElement) {
        const p = getComputedStyle(a).position
        if (p === 'sticky' || p === 'fixed') return a
      }
      return null
    }
    for (const root of roots) {
      const fields = Array.from(
        root.querySelectorAll(
          'input:not([type=checkbox]):not([type=radio]):not([type=hidden]), [role=combobox], select, textarea'
        )
      ).filter(shown)
      const buttons = Array.from(root.querySelectorAll('button, a[href], [role=button]')).filter(
        (b) => shown(b) && !b.closest('[role=combobox]')
      )
      for (const f of fields) {
        // The field's frame: the bordered wrapper around an input with an icon.
        let frame: Element = f
        for (let a = f.parentElement; a && a !== root; a = a.parentElement) {
          if (a.querySelector('button, a[href]') && a.contains(f)) break
          if (parseFloat(getComputedStyle(a).borderLeftWidth) > 0) frame = a
          if (a.getBoundingClientRect().width > f.getBoundingClientRect().width + 80) break
        }
        const fr = frame.getBoundingClientRect()
        const fLayer = pinnedOf(f)
        for (const b of buttons) {
          if (frame.contains(b)) continue
          // A sticky or fixed action bar scrolls over the page: a field that
          // passes under it is not beside the bar's buttons (and a pinned
          // field is not beside the page's).
          if (pinnedOf(b) !== fLayer) continue
          const br = b.getBoundingClientRect()
          if (br.bottom <= fr.top + 2 || br.top >= fr.bottom - 2) continue
          const gap =
            br.left >= fr.right - 1
              ? br.left - fr.right
              : fr.left >= br.right - 1
                ? fr.left - br.right
                : -1
          if (gap < 0 || gap >= 7.5) continue
          // One segmented control drawn in one shared frame is meant to touch;
          // two framed controls pressed together are not (/scope: the filter
          // button's border against the search box's).
          const group = b.closest('[role=group], [data-slot*="group"]')
          if (group && group.contains(f) && parseFloat(getComputedStyle(group).borderLeftWidth) > 0)
            continue
          out.joined.push(
            `button ${Math.round(gap)}px from a field: "${nameOf(b)}" | "${nameOf(f)}"`
          )
        }
      }
    }
    // ---- cutMeaning: a text cut by its own ellipsis or line clamp. The
    // ellipsis says something is missing, not what: a status reason, a
    // metric's label or a sentence must show in full (wrap, a shorter plain
    // label). Only a name or title (the row's identity, opened in full one
    // click away) or an element marked `data-cut-tooltip` may end in an
    // ellipsis, and then only with its full text reachable.
    const flat = (s: string | null | undefined) => (s ?? '').replace(/\s+/g, ' ').trim()
    // The full text a pointer, a long press or a screen reader reaches: a
    // title, an aria label or description on the element or around it (up to
    // its table cell or card field), or a tooltip trigger.
    const STOP =
      'td, th, [role=cell], [role=gridcell], [role=columnheader], [data-slot^="mobile-card-"], [data-cut-tooltip]'
    const reachable = (el: Element, full: string): boolean => {
      const want = flat(full).toLowerCase()
      for (let a: Element | null = el, up = 0; a && up < 6; a = a.parentElement, up++) {
        if (a.matches('[data-slot="tooltip-trigger"]')) return true
        for (const attr of ['title', 'aria-label', 'aria-description']) {
          const v = flat(a.getAttribute(attr)).toLowerCase()
          if (v && v.includes(want)) return true
        }
        if (a !== el && a.matches(STOP)) break
      }
      return false
    }
    const cssName = (a: Element) => {
      let p = a.tagName.toLowerCase()
      const slot = a.getAttribute('data-slot')
      const col = a.getAttribute('data-column')
      const kind = a.getAttribute('data-column-kind')
      const role = a.getAttribute('role')
      if (slot) p += `[data-slot="${slot}"]`
      if (col) p += `[data-column="${col}"]`
      // A table cell names its column's kind (the cells carry no id).
      else if (kind && /^(td|th)$/i.test(a.tagName)) p += `[data-column-kind="${kind}"]`
      if (role && !slot) p += `[role=${role}]`
      if (a.id && /^[a-z][\w-]*$/i.test(a.id) && !/^radix/.test(a.id)) p += `#${a.id}`
      const cls = Array.from(a.classList).filter((c) => /^(truncate|line-clamp-\d+)$/.test(c))
      if (cls.length) p += `.${cls.join('.')}`
      return { p, anchored: !!(slot || col || (a.id && !/^radix/.test(a.id))) }
    }
    const selectorOf = (el: Element) => {
      const parts: string[] = []
      for (
        let a: Element | null = el;
        a && a !== document.body && parts.length < 4;
        a = a.parentElement
      ) {
        const { p, anchored } = cssName(a)
        parts.unshift(p)
        if (anchored) break
      }
      return parts.join(' > ')
    }
    // The characters drawn before the cut: laid out inside the box's content
    // edge (an ellipsis) or above its bottom edge (a clamp).
    const visibleText = (el: HTMLElement, clamp: boolean) => {
      const r = el.getBoundingClientRect()
      const cs = getComputedStyle(el)
      const rtl = cs.direction === 'rtl'
      const start = r.left + el.clientLeft + parseFloat(cs.paddingLeft)
      const end = r.left + el.clientLeft + el.clientWidth - parseFloat(cs.paddingRight)
      const bottom = r.top + el.clientTop + el.clientHeight - parseFloat(cs.paddingBottom)
      let shownText = ''
      let seen = 0
      const tw = document.createTreeWalker(el, NodeFilter.SHOW_TEXT)
      const rg = document.createRange()
      for (let n = tw.nextNode(); n && seen < 400; n = tw.nextNode()) {
        const text = n.textContent ?? ''
        for (let i = 0; i < text.length && seen < 400; i++, seen++) {
          rg.setStart(n, i)
          rg.setEnd(n, i + 1)
          const b = rg.getBoundingClientRect()
          // A collapsed space has no box; a letter with none was not drawn
          // (a line past the clamp).
          if (b.width === 0 && b.height === 0) {
            if (/\s/.test(text[i])) {
              shownText += text[i]
              continue
            }
            if (!clamp) return flat(shownText)
            continue
          }
          const inside = clamp
            ? b.bottom <= bottom + 0.5
            : rtl
              ? b.left >= start - 0.5
              : b.right <= end + 0.5
          if (inside) shownText += text[i]
          else if (!clamp) return flat(shownText)
        }
      }
      return flat(shownText)
    }
    // The text's laid-out extent past the content edge (the ellipsis only
    // paints over it): rounding alone never makes a cut.
    const overflowsBox = (el: HTMLElement) => {
      const r = el.getBoundingClientRect()
      const cs = getComputedStyle(el)
      const start = r.left + el.clientLeft + parseFloat(cs.paddingLeft)
      const end = r.left + el.clientLeft + el.clientWidth - parseFloat(cs.paddingRight)
      const rg = document.createRange()
      rg.selectNodeContents(el)
      const boxes = Array.from(rg.getClientRects()).filter((b) => b.width > 0.5)
      return boxes.some((b) => b.right > end + 1 || b.left < start - 1)
    }
    type Cut = { el: Element; sel: string; visible: string; full: string; note: string }
    const cuts: Cut[] = []
    for (const root of roots) {
      for (const node of [root, ...Array.from(root.querySelectorAll('*'))]) {
        if (!(node instanceof HTMLElement)) continue
        if (node.matches('input, textarea, select, option, svg, svg *')) continue
        const cs = getComputedStyle(node)
        const ellipsis =
          cs.textOverflow === 'ellipsis' &&
          !/flex|grid/.test(cs.display) &&
          cs.overflowX !== 'visible' &&
          node.scrollWidth > node.clientWidth
        // A clamped box computes to `flow-root` in current Chromium, not
        // `-webkit-box`: the clamp itself is the sign.
        const clamp =
          !ellipsis &&
          /\d/.test(cs.webkitLineClamp) &&
          cs.overflowY !== 'visible' &&
          node.scrollHeight > node.clientHeight + 1
        if (!ellipsis && !clamp) continue
        const full = flat(node.textContent)
        if (!full || !shown(node)) continue
        if (ellipsis && !overflowsBox(node)) continue
        const visible = visibleText(node, clamp)
        if (visible === full) continue
        const kind = node.closest('[data-column-kind]')?.getAttribute('data-column-kind')
        const optOut = node.closest('[data-cut-tooltip]')
        const reach = reachable(node, full)
        if ((kind === 'name' || optOut) && reach) continue
        const note = optOut
          ? ' (marked data-cut-tooltip, no tooltip or title holds the full text)'
          : kind === 'name'
            ? ' (name column, no tooltip or title holds the full text)'
            : ''
        cuts.push({ el: node, sel: selectorOf(node), visible, full, note })
      }
    }
    // One line per element pattern (a column's cells, a strip's tiles), the
    // first example and the count; an outer box around a reported inner one
    // says the same cut again.
    const inner = cuts.filter((c) => !cuts.some((o) => o !== c && c.el.contains(o.el)))
    const groups = new Map<string, { c: Cut; n: number }>()
    for (const c of inner) {
      const g = groups.get(c.sel)
      if (g) g.n++
      else groups.set(c.sel, { c, n: 1 })
    }
    for (const [sel, { c, n }] of groups)
      out.cutMeaning.push(
        `cut "${short(c.visible, 60)}…" of "${short(c.full, 120)}" at ${sel}${n > 1 ? ` (${n} elements)` : ''}${c.note}`
      )

    // ---- hollowCard: a framed card whose content stops well above its
    // inner bottom edge. Content is what paints: text (its line boxes, not the
    // box that holds it), media and controls, a box with a background or a
    // border, cut to any box that clips it. A fill area (HOLLOW_FILL) is
    // content to its whole box: it is drawn to fill the room on purpose.
    const HOLLOW_FILL = [
      // A chart's plot box (recharts sizes its SVG to it).
      '.recharts-responsive-container',
      // A zoomable canvas (React Flow): its nodes sit where a person put them.
      '.react-flow',
      '[data-layout-canvas]',
      // The shared empty state: it centres itself in the room it is given.
      '[data-slot="empty-state"]',
    ].join(',')
    const MEDIA = /^(IMG|svg|CANVAS|VIDEO|IFRAME|INPUT|TEXTAREA|SELECT|BUTTON)$/
    const clear = (c: string) => /rgba\(0, 0, 0, 0\)|transparent/.test(c)
    const textRange = document.createRange()
    const contentBottom = (box: Element, clipAt: number): number => {
      let bottom = -Infinity
      const walk = (e: Element, clip: number) => {
        const s = getComputedStyle(e)
        if (s.display === 'none' || s.visibility === 'hidden' || s.opacity === '0') return
        const r = e.getBoundingClientRect()
        const big = r.width >= 2 && r.height >= 2
        if (e.matches(HOLLOW_FILL) || MEDIA.test(e.tagName)) {
          if (big) bottom = Math.max(bottom, Math.min(r.bottom, clip))
          return
        }
        if (
          big &&
          (!clear(s.backgroundColor) ||
            parseFloat(s.borderBottomWidth) > 0 ||
            parseFloat(s.borderTopWidth) > 0)
        )
          bottom = Math.max(bottom, Math.min(r.bottom, clip))
        for (const n of Array.from(e.childNodes)) {
          if (n.nodeType !== 3 || !(n.textContent ?? '').trim()) continue
          textRange.selectNodeContents(n)
          const t = textRange.getBoundingClientRect()
          if (t.height > 0) bottom = Math.max(bottom, Math.min(t.bottom, clip))
        }
        const inner = s.overflowY === 'visible' ? clip : Math.min(clip, r.bottom)
        for (const c of Array.from(e.children)) walk(c, inner)
      }
      for (const c of Array.from(box.children)) walk(c, clipAt)
      for (const n of Array.from(box.childNodes)) {
        if (n.nodeType !== 3 || !(n.textContent ?? '').trim()) continue
        textRange.selectNodeContents(n)
        const t = textRange.getBoundingClientRect()
        if (t.height > 0) bottom = Math.max(bottom, Math.min(t.bottom, clipAt))
      }
      return bottom
    }
    const framed = (el: Element) => {
      // A field is not a card (a tall text area is empty until typed in).
      if (el.matches(`input,select,textarea,[role=textbox],[contenteditable],${HOLLOW_FILL}`))
        return false
      if (el.closest('svg, .react-flow, [data-layout-canvas]')) return false
      const s = getComputedStyle(el)
      if (parseFloat(s.borderTopLeftRadius) < 4 && parseFloat(s.borderBottomRightRadius) < 4)
        return false
      if (clear(s.backgroundColor)) return false
      return (['Top', 'Right', 'Bottom', 'Left'] as const).every(
        (k) => parseFloat(s[`border${k}Width`]) > 0 && s[`border${k}Style`] !== 'none'
      )
    }
    type Hollow = { gap: number; height: number; limit: number }
    const measureCard = (el: Element): Hollow => {
      const r = el.getBoundingClientRect()
      const s = getComputedStyle(el)
      const top = r.top + parseFloat(s.borderTopWidth) + parseFloat(s.paddingTop)
      const innerBottom = r.bottom - parseFloat(s.borderBottomWidth) - parseFloat(s.paddingBottom)
      const clipAt = s.overflowY === 'visible' ? Infinity : r.bottom
      const last = Math.max(top, contentBottom(el, clipAt))
      return {
        gap: Math.round(innerBottom - last),
        height: Math.round(r.height),
        limit: Math.max(64, Math.round(r.height * 0.3)),
      }
    }
    // The neighbours in the row the card stands in: it climbs through
    // wrappers it reaches the bottom of (a cell with a heading above the
    // card), then takes the siblings of a grid or row flex box that share its
    // height band.
    const rowNeighbours = (card: Element, root: Element): Element[] => {
      let x: Element = card
      for (let i = 0; i < 8 && x !== root; i++) {
        const p = x.parentElement
        if (!p) break
        const ps = getComputedStyle(p)
        const xr = x.getBoundingClientRect()
        const row =
          /grid/.test(ps.display) || (/flex/.test(ps.display) && !/column/.test(ps.flexDirection))
        if (row) {
          const sibs = Array.from(p.children).filter((c) => {
            if (c === x || !shown(c)) return false
            const cr = c.getBoundingClientRect()
            const band = Math.min(cr.bottom, xr.bottom) - Math.max(cr.top, xr.top)
            const side = cr.right <= xr.left + 2 || cr.left >= xr.right - 2
            return side && band > Math.min(cr.height, xr.height) / 2
          })
          if (sibs.length) return sibs
        }
        const pr = p.getBoundingClientRect()
        const room = pr.bottom - parseFloat(ps.borderBottomWidth) - parseFloat(ps.paddingBottom)
        if (room - xr.bottom > 4) break
        x = p
      }
      return []
    }
    // A neighbour fills the row: the card in it (or the cell itself) is not
    // hollow.
    const fillsRow = (cell: Element) => {
      const cr = cell.getBoundingClientRect()
      const cards = [cell, ...Array.from(cell.querySelectorAll('*'))].filter(
        (e) => Math.abs(e.getBoundingClientRect().bottom - cr.bottom) <= 4 && framed(e)
      )
      if (cards.length) {
        const m = measureCard(cards[0])
        return m.gap <= m.limit
      }
      return cr.bottom - Math.max(cr.top, contentBottom(cell, Infinity)) <= 64
    }
    type HollowHit = { el: Element; sel: string; m: Hollow }
    const hollows: HollowHit[] = []
    for (const root of roots) {
      for (const el of [root, ...Array.from(root.querySelectorAll('*'))]) {
        if (!framed(el) || !shown(el)) continue
        const r = el.getBoundingClientRect()
        if (r.width < 120) continue
        const m = measureCard(el)
        if (m.gap <= m.limit) continue
        if (rowNeighbours(el, root).some(fillsRow)) continue
        hollows.push({ el, sel: selectorOf(el), m })
      }
    }
    const hollowGroups = new Map<string, { h: HollowHit; n: number }>()
    for (const h of hollows) {
      const g = hollowGroups.get(h.sel)
      if (g) g.n++
      else hollowGroups.set(h.sel, { h, n: 1 })
    }
    for (const [sel, { h, n }] of hollowGroups)
      out.hollowCard.push(
        `card ends ${h.m.gap}px below its last content (${h.m.height}px tall, limit ${h.m.limit}px) at ${sel}${n > 1 ? ` (${n} cards)` : ''} "${short(h.el.textContent, 40)}"`
      )

    // ---- The control-shape kinds (owner reports 2026-11-27): a chevron
    // floating mid-control, a queue row's action floating mid-row, a select
    // three lines tall in a 32 px toolbar, a toolbar's buttons cut by the
    // window's edge.
    const rtlOf = (el: Element) => getComputedStyle(el).direction === 'rtl'
    const innerBox = (el: Element) => {
      const r = el.getBoundingClientRect()
      const s = getComputedStyle(el)
      return {
        left: r.left + parseFloat(s.borderLeftWidth) + parseFloat(s.paddingLeft),
        right: r.right - parseFloat(s.borderRightWidth) - parseFloat(s.paddingRight),
      }
    }
    const painted = (el: Element) => {
      const s = getComputedStyle(el)
      return s.display !== 'none' && s.visibility !== 'hidden' && s.opacity !== '0'
    }
    // Horizontal extents of what a box paints: its text line boxes, its svgs
    // and images, and boxes with a background or border, each cut to the box.
    const contentSpans = (box: Element, skip: Element | null) => {
      const spans: { left: number; right: number }[] = []
      const rg = document.createRange()
      const walk = (e: Element) => {
        if (e === skip || !painted(e)) return
        if (e.getAttribute('aria-hidden') === 'true' && e.tagName !== 'svg') return
        if (/^(svg|IMG)$/.test(e.tagName)) {
          const r = e.getBoundingClientRect()
          if (r.width >= 1) spans.push({ left: r.left, right: r.right })
          return
        }
        const s = getComputedStyle(e)
        if (e !== box && (!clear(s.backgroundColor) || parseFloat(s.borderLeftWidth) > 0)) {
          const r = e.getBoundingClientRect()
          if (r.width >= 2 && r.height >= 2) spans.push({ left: r.left, right: r.right })
        }
        for (const n of Array.from(e.childNodes)) {
          if (n.nodeType === 3 && (n.textContent ?? '').trim()) {
            rg.selectNodeContents(n)
            for (const b of Array.from(rg.getClientRects()))
              if (b.width >= 1) spans.push({ left: b.left, right: b.right })
          } else if (n.nodeType === 1) walk(n as Element)
        }
      }
      walk(box)
      return spans
    }

    // ---- deadSpace: a control with a trailing icon (a chevron, a caret: a
    // combobox, a menu or popup button, a button ending in an svg) whose icon
    // stands more than 12 px from the control's inner end, or more than 16 px
    // after the control's text (empty room inside the control: "Target: All"
    // in a box sized for "Known exploited"). Exempt from the second only a
    // control that holds one width by design (`data-hold-width`, a
    // `ToolbarSlot` sized by every value it can show) and a field that fills
    // its column (a form's full-width select: its chevron is at its end).
    const TRAILING =
      '[role=combobox]:not(input), button[aria-haspopup], [role=button][aria-haspopup], [data-slot="select-trigger"], [data-slot="filter-select"], [data-slot="button"], button'
    for (const root of roots) {
      for (const c of Array.from(root.querySelectorAll(TRAILING))) {
        if (!shown(c) || c.closest('.react-flow, [data-layout-canvas]')) continue
        const r = c.getBoundingClientRect()
        if (r.width < 48 || r.height > 64) continue
        const rtl = rtlOf(c)
        // The trailing icon: the icon-sized svg drawn furthest towards the
        // end, with text before it and nothing after it. Found by position,
        // not by markup, so a group (a filter token: its trigger, then an
        // empty room kept for its clear button) is measured as one control.
        const svgs = Array.from(c.querySelectorAll('svg')).filter((g) => {
          if (!painted(g) || hidden(g)) return false
          const gr = g.getBoundingClientRect()
          return gr.width >= 8 && gr.width <= 24
        })
        if (!svgs.length) continue
        const last = svgs.reduce((x, y) => {
          const xr = x.getBoundingClientRect()
          const yr = y.getBoundingClientRect()
          return (rtl ? yr.left < xr.left : yr.right > xr.right) ? y : x
        })
        const icon = last.getBoundingClientRect()
        const others = contentSpans(c, last).filter((sp) => sp.right - sp.left >= 1)
        if (!others.length) continue
        if (others.some((sp) => (rtl ? sp.left < icon.left - 1 : sp.right > icon.right + 1)))
          continue
        const inner = innerBox(c)
        const tail = Math.round(rtl ? icon.left - inner.left : inner.right - icon.right)
        const name = nameOf(c)
        if (tail > 12) {
          out.deadSpace.push(
            `trailing icon ${tail}px from the end of "${name}" (${Math.round(r.width)}px wide)`
          )
          continue
        }
        // A select field may be given a width (a form column, a set toolbar
        // width) with its chevron pinned to its end; a filter token, a menu
        // button or a button hugs what it shows.
        if (c.matches('[data-slot="select-trigger"], [role=combobox]')) continue
        if (c.closest('[data-hold-width]') || c.querySelector('[data-slot="toolbar-slot"]'))
          continue
        // In the Filters sheet a token is a full-width field: its trigger
        // grows and pins the chevron to its end, as a select field does.
        if (c.closest('[data-slot="filter-sheet"] [data-slot="filter-select"]')) continue
        const p = c.parentElement
        if (p && painted(p)) {
          const pi = innerBox(p)
          if (r.width >= pi.right - pi.left - 2) continue
        }
        const spans = contentSpans(c, last).filter((s) =>
          rtl ? s.left >= icon.right - 1 : s.right <= icon.left + 1
        )
        if (!spans.length) continue
        const end = rtl
          ? Math.min(...spans.map((s) => s.left))
          : Math.max(...spans.map((s) => s.right))
        const gap = Math.round(rtl ? end - icon.right : icon.left - end)
        if (gap > 16)
          out.deadSpace.push(
            `${gap}px of empty room before the trailing icon of "${name}" (${Math.round(r.width)}px wide)`
          )
      }
    }

    // ---- controlDeadRoom: at the default desktop size, a button or select
    // trigger whose content uses under 55 % of its width, with 24 px or more
    // of it empty once its padding and the kit gaps are counted (the findings
    // Group select: "Group" in a box sized for "Component"). The content is
    // what the control paints (contentSpans), cut to its inner box, merged
    // into pieces; each gap between pieces is allowed the kit's 8 px (or the
    // control's own gap). Left out: a control under 64 px (an icon square, a
    // short text button), a form field with a visible label, and a control
    // that fills its column, a grid track or a flex row.
    // The default desktop size (CONTROL_DEAD_ROOM_WIDTH, a literal here: the
    // page script sees only its arguments).
    if (window.innerWidth === 1440) {
      const DEAD_ROOM_CONTROLS =
        '[data-slot="select-trigger"], [role=combobox]:not(input), [data-slot="button"], button[aria-haspopup], [data-slot="filter-select"]'
      const labelled = (c: Element) => {
        const id = c.getAttribute('id')
        const seen = (l: Element | null) => !!l && shown(l) && !!short(l.textContent)
        if (
          id &&
          Array.from(document.querySelectorAll(`label[for="${CSS.escape(id)}"]`)).some(seen)
        )
          return true
        if (seen(c.closest('label'))) return true
        return (c.getAttribute('aria-labelledby') ?? '')
          .split(/\s+/)
          .filter(Boolean)
          .some((ref) => seen(document.getElementById(ref)))
      }
      const fills = (c: Element, r: DOMRect) => {
        const p = c.parentElement
        if (!p) return false
        const ps = getComputedStyle(p)
        const cs = getComputedStyle(c)
        if (/flex/.test(ps.display) && parseFloat(cs.flexGrow) > 0) return true
        if (/grid/.test(ps.display)) {
          const tracks = ps.gridTemplateColumns
            .split(' ')
            .map((x) => parseFloat(x))
            .filter((x) => x > 0)
          if (tracks.some((t) => Math.abs(t - r.width) <= 2)) return true
        }
        const pi = innerBox(p)
        return r.width >= pi.right - pi.left - 2
      }
      // What a control paints, decorative parts included: a key cap is
      // aria-hidden (the button names the action) yet takes its room, and a
      // DecorativeText draws its text as generated content (its box counts).
      const generated = (e: Element) => {
        const c = getComputedStyle(e, '::before').content
        return !!c && c !== 'none' && c !== 'normal' && c !== '""'
      }
      const paintedSpans = (box: Element) => {
        const spans: { left: number; right: number }[] = []
        const rg = document.createRange()
        const walk = (e: Element) => {
          if (!painted(e)) return
          // A ToolbarSlot holds the width of the widest text the control can
          // show (so choosing a value moves nothing): that width is content.
          if (/^(svg|IMG)$/.test(e.tagName) || e.getAttribute('data-slot') === 'toolbar-slot') {
            const r = e.getBoundingClientRect()
            if (r.width >= 1) spans.push({ left: r.left, right: r.right })
            return
          }
          const s = getComputedStyle(e)
          if (
            e !== box &&
            (!clear(s.backgroundColor) || parseFloat(s.borderLeftWidth) > 0 || generated(e))
          ) {
            const r = e.getBoundingClientRect()
            if (r.width >= 2 && r.height >= 2) spans.push({ left: r.left, right: r.right })
          }
          for (const n of Array.from(e.childNodes)) {
            if (n.nodeType === 3 && (n.textContent ?? '').trim()) {
              rg.selectNodeContents(n)
              for (const b of Array.from(rg.getClientRects()))
                if (b.width >= 1) spans.push({ left: b.left, right: b.right })
            } else if (n.nodeType === 1) walk(n as Element)
          }
        }
        walk(box)
        return spans
      }
      for (const root of roots) {
        for (const c of Array.from(root.querySelectorAll(DEAD_ROOM_CONTROLS))) {
          if (!shown(c) || c.closest('.react-flow, [data-layout-canvas]')) continue
          // The outer control only: a filter token's trigger is its group's.
          const outer = c.parentElement?.closest(DEAD_ROOM_CONTROLS)
          if (outer && root.contains(outer)) continue
          const r = c.getBoundingClientRect()
          if (r.width < 64 || r.height > 64) continue
          if (c.matches('[data-slot="select-trigger"], [role=combobox]') && labelled(c)) continue
          if (fills(c, r)) continue
          const inner = innerBox(c)
          const cut = paintedSpans(c)
            .map((sp) => ({
              left: Math.max(sp.left, inner.left),
              right: Math.min(sp.right, inner.right),
            }))
            .filter((sp) => sp.right - sp.left >= 1)
            .sort((a, b) => a.left - b.left)
          if (!cut.length) continue
          const pieces: { left: number; right: number }[] = []
          for (const sp of cut) {
            const last = pieces[pieces.length - 1]
            if (last && sp.left <= last.right + 0.5) last.right = Math.max(last.right, sp.right)
            else pieces.push({ ...sp })
          }
          const used = pieces.reduce((a, sp) => a + sp.right - sp.left, 0)
          const gap = Math.max(8, parseFloat(getComputedStyle(c).columnGap) || 0)
          const empty = Math.round(inner.right - inner.left - used - gap * (pieces.length - 1))
          const share = used / r.width
          if (share < 0.55 && empty >= 24)
            out.controlDeadRoom.push(
              `"${nameOf(c)}" uses ${Math.round(share * 100)} % of its ${Math.round(r.width)}px (${empty}px empty)`
            )
        }
      }
    }

    // ---- floatingAction: a list row's action that stands neither at the
    // row's start nor at its end: nothing of the row after it, yet more than
    // 64 px short of the row's inner end ("Validate" in the middle of a
    // 1500 px "Waiting for you" row).
    for (const root of roots) {
      for (const row of Array.from(root.querySelectorAll('li, [role=listitem]'))) {
        if (!shown(row)) continue
        const rr = row.getBoundingClientRect()
        if (rr.width < 480) continue
        const rtl = rtlOf(row)
        const inner = innerBox(row)
        const actions = Array.from(row.querySelectorAll('[data-slot="button"]')).filter(
          (b) => shown(b) && b.closest('li, [role=listitem]') === row
        )
        for (const b of actions) {
          const br = b.getBoundingClientRect()
          const fromEnd = Math.round(rtl ? br.left - inner.left : inner.right - br.right)
          const fromStart = Math.round(rtl ? inner.right - br.right : br.left - inner.left)
          if (fromEnd <= 64 || fromStart <= 64) continue
          // Anything of the row past the action, on the action's line?
          const after = contentSpans(row, b).some((s) => {
            return rtl ? s.right <= br.left + 1 && s.right > inner.left : s.left >= br.right - 1
          })
          if (after) continue
          out.floatingAction.push(
            `action "${nameOf(b)}" floats ${fromEnd}px short of its row's end (${Math.round(rr.width)}px row)`
          )
        }
      }
    }

    // ---- tallControl: a button, select or filter token more than 1.5x as
    // tall as the other controls of its row (a select whose value wrapped
    // onto three lines beside 32 px buttons). The row is the nearest flex or
    // grid box that lays the control out beside others.
    const SHAPED =
      '[data-slot="button"], [data-slot="select-trigger"], [data-slot="filter-select"], [role=combobox]:not(input)'
    for (const root of roots) {
      const ctrls = Array.from(root.querySelectorAll(SHAPED)).filter(
        (c) => shown(c) && !c.parentElement?.closest(SHAPED)
      )
      const seen = new Set<Element>()
      for (const c of ctrls) {
        const r = c.getBoundingClientRect()
        let box: Element | null = c.parentElement
        for (; box && box !== root.parentElement; box = box.parentElement) {
          const s = getComputedStyle(box)
          if (s.display === 'contents') continue
          if (/flex/.test(s.display) && !/column/.test(s.flexDirection)) break
          if (/grid/.test(s.display)) break
        }
        if (!box) continue
        const peers = ctrls.filter((o) => {
          if (o === c || !box!.contains(o)) return false
          const or = o.getBoundingClientRect()
          // A text link drawn as a kit button (variant link) is a line of
          // text, not a control of the row's height.
          if (o.matches('[data-variant="link"]') || or.height < 24) return false
          // Beside it: the two share part of their height band.
          return Math.min(or.bottom, r.bottom) - Math.max(or.top, r.top) > 4
        })
        if (!peers.length) continue
        const hs = peers.map((o) => o.getBoundingClientRect().height).sort((a, b) => a - b)
        const median = hs[Math.floor(hs.length / 2)]
        if (r.height > median * 1.5 && r.height - median > 12 && !seen.has(c)) {
          seen.add(c)
          out.tallControl.push(
            `control "${nameOf(c)}" is ${Math.round(r.height)}px tall beside ${Math.round(median)}px controls`
          )
        }
      }
    }

    // ---- pastEdge: a control drawn past the window's edge, or past the
    // page column's edge, outside a box made to scroll sideways (a table's
    // scroller, the page tab strip, a canvas): the toolbar's "Refresh" and
    // "Display" cut at the right of the window.
    const SIDEWAYS =
      '[data-slot="table-container"], [data-tab-strip], .react-flow, [data-layout-canvas], [data-scroll-x]'
    const content = document.querySelector('#content')
    for (const root of roots) {
      // The page column bounds a page's controls; an overlay (a dialog, a
      // sheet) is bounded by the window only.
      const column = content && content.contains(root) ? content : document.documentElement
      const colBox = column.getBoundingClientRect()
      const edgeR = Math.min(vw, colBox.right)
      const edgeL = Math.max(0, colBox.left)
      for (const c of Array.from(root.querySelectorAll(CONTROL))) {
        const outer = c.parentElement?.closest(CONTROL)
        if (outer && root.contains(outer)) continue
        if (!shown(c) || c.closest(SIDEWAYS)) continue
        // Inside a box of its own that scrolls sideways (a wide preview): a
        // control out of view there is reached by scrolling.
        let scrolls = false
        for (
          let a = c.parentElement;
          a && a !== column && a !== document.body;
          a = a.parentElement
        ) {
          if (
            /auto|scroll/.test(getComputedStyle(a).overflowX) &&
            a.scrollWidth > a.clientWidth + 1
          ) {
            scrolls = true
            break
          }
        }
        if (scrolls) continue
        const r = c.getBoundingClientRect()
        const past = Math.round(Math.max(r.right - edgeR, edgeL - r.left))
        if (past > 1)
          out.pastEdge.push(
            `control "${nameOf(c)}" ${past}px past the ${r.right > edgeR ? (edgeR === vw ? 'window' : 'page column') : 'start'} edge`
          )
      }
    }

    // ---- cellCrowd: in a table row or a list row drawn between lines, a
    // text line or a chip closer than 3 px to the row's ruled top or bottom
    // edge, or across it (a "Ransomware" chip crossing the row's bottom
    // border, owner 2026-11-27). Only an edge with a line on it counts: the
    // row's own border, or its neighbour's border on that side.
    const CHIP =
      '[data-slot="badge"], [data-slot="signal-chip"], [data-slot="status-lozenge"], [data-slot="severity-badge"]'
    const bw = (el: Element | null, side: 'Top' | 'Bottom') => {
      if (!el) return 0
      const s = getComputedStyle(el)
      return s[`border${side}Style`] === 'none' ? 0 : parseFloat(s[`border${side}Width`])
    }
    // The kit pads a cell 4 px; a glyph's box may overhang its line box by
    // up to 1 px, so content 3 px or more from a ruled edge is clear of it.
    const CROWD = 3
    const crowdRange = document.createRange()
    for (const root of roots) {
      for (const row of Array.from(root.querySelectorAll('tr, [role=row], li'))) {
        if (!shown(row) || row.closest('.react-flow, [data-layout-canvas]')) continue
        // A header row is laid out by its own rules; a row in a sideways
        // scroller still has its own height.
        if (row.closest('thead')) continue
        const rr = row.getBoundingClientRect()
        if (rr.height < 16) continue
        // The row's box: a table row's cells may draw the line.
        const cell = row.matches('tr') ? row.querySelector('td, th') : null
        const ruleTop =
          bw(row, 'Top') > 0 || bw(cell, 'Top') > 0 || bw(row.previousElementSibling, 'Bottom') > 0
        const ruleBottom =
          bw(row, 'Bottom') > 0 ||
          bw(cell, 'Bottom') > 0 ||
          bw(row.nextElementSibling, 'Top') > 0 ||
          // A divide-y list rules every row but the last from above.
          (!!row.nextElementSibling && bw(row.nextElementSibling, 'Top') > 0)
        if (!ruleTop && !ruleBottom) continue
        const boxes: { top: number; bottom: number; what: string }[] = []
        for (const chip of Array.from(row.querySelectorAll(CHIP))) {
          if (!shown(chip) || chip.closest('tr, [role=row], li') !== row) continue
          const r = chip.getBoundingClientRect()
          boxes.push({
            top: r.top,
            bottom: r.bottom,
            what: `chip "${short(chip.textContent, 30)}"`,
          })
        }
        const tw = document.createTreeWalker(row, NodeFilter.SHOW_TEXT)
        for (let n = tw.nextNode(); n; n = tw.nextNode()) {
          const host = n.parentElement
          if (!host || !(n.textContent ?? '').trim() || hidden(host)) continue
          if (host.closest('tr, [role=row], li') !== row || host.closest(CHIP)) continue
          // What is drawn: a line clamp or a clipping box (up to the row)
          // hides the lines past it.
          let clipTop = -Infinity
          let clipBottom = Infinity
          for (let a: Element | null = host; a && a !== row; a = a.parentElement) {
            if (getComputedStyle(a).overflowY !== 'visible') {
              const ar = a.getBoundingClientRect()
              clipTop = Math.max(clipTop, ar.top)
              clipBottom = Math.min(clipBottom, ar.bottom)
            }
          }
          crowdRange.selectNodeContents(n)
          for (const b of Array.from(crowdRange.getClientRects())) {
            if (b.width < 1 || b.height < 1) continue
            const top = Math.max(b.top, clipTop)
            const bottom = Math.min(b.bottom, clipBottom)
            if (bottom - top < 1) continue
            boxes.push({ top, bottom, what: `text "${short(n.textContent, 30)}"` })
          }
        }
        const inTop = rr.top + bw(row, 'Top')
        const inBottom = rr.bottom - bw(row, 'Bottom')
        for (const b of boxes) {
          // Wholly outside the row (a popover anchored to it, a row cut by
          // its scroller): not the row's own content.
          if (b.bottom <= rr.top || b.top >= rr.bottom) continue
          const below = Math.round((inBottom - b.bottom) * 10) / 10
          const above = Math.round((b.top - inTop) * 10) / 10
          if (ruleBottom && below < CROWD) {
            out.cellCrowd.push(
              `${b.what} ${below < 0 ? `${-below}px past` : `${below}px from`} its row's bottom edge (${Math.round(rr.height)}px row)`
            )
            break
          }
          if (ruleTop && above < CROWD) {
            out.cellCrowd.push(
              `${b.what} ${above < 0 ? `${-above}px past` : `${above}px from`} its row's top edge (${Math.round(rr.height)}px row)`
            )
            break
          }
        }
      }
    }

    // ---- rowWrap / chipCut / columnDeadRoom: the rows of a list table
    // (`[data-slot=table-container]`, the shared DataTable) are one line
    // each at the table's density (owner report 2026-11-30, /assets: the
    // Labels cell stacked its chips onto four lines and cut "Google Tag M"
    // at the column edge, and Service facts left 250 px blank before the
    // next column).
    //   rowWrap         a cell whose chips sit on more than one line, or a
    //                   row more than 4 px taller than the table's usual
    //                   (median) row
    //   chipCut         a chip in a cell drawn past the edge of a box that
    //                   clips it (the cell, a chip row), a chip drawn
    //                   across its column's edge with no clipping box, or
    //                   whose own text is cut with no ellipsis
    //   columnDeadRoom  on a content-sized table (`data-column-sizing=
    //                   content`), a column whose content (and header) uses
    //                   under 40 % of its width on every row, with 64 px or
    //                   more left over; the checkbox, row menu and decision
    //                   columns and the name (the one column that flexes,
    //                   D6) are left out
    const CELL_CHIP =
      '[data-slot="tag"], [data-slot="fact-chip"], [data-slot="badge"], [data-slot="signal-chip"], [data-slot="status-lozenge"], [data-slot="severity-badge"]'
    // A chip list's "+N" opener, and the room one cut chip needs beside it.
    const MORE_ONLY = /^\s*\+\s?\d+\s*$/
    const CHIP_ROOM = 64
    // A progress bar is drawn content too: a progress cell fills its column.
    const CELL_BOX = `svg, img, input, select, textarea, [role="progressbar"], [role="meter"], ${CELL_CHIP}`
    const wrapRange = document.createRange()
    // What a person sees: aria-hidden decoration (run glyphs, a rate drawn
    // beside its accessible name) is drawn all the same, so these checks
    // read it; display, visibility, opacity and sr-only boxes still hide.
    const unseen = (el: Element): boolean => {
      for (let a: Element | null = el; a; a = a.parentElement) {
        const cs = getComputedStyle(a)
        if (cs.display === 'none' || cs.visibility === 'hidden' || cs.opacity === '0') return true
        const r = a.getBoundingClientRect()
        if ((r.width <= 1 || r.height <= 1) && /hidden|clip/.test(cs.overflowX + cs.overflowY))
          return true
        if (cs.clip !== 'auto' && cs.clip !== '') return true
      }
      return false
    }
    const seen = (el: Element) => {
      const r = el.getBoundingClientRect()
      return r.width >= 1 && r.height >= 1 && !unseen(el)
    }
    /** The inline extent [left, right] of what a cell draws (decoration included). */
    const seenExtent = (cell: Element): [number, number] | null => {
      let left = Infinity
      let right = -Infinity
      const tw = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT)
      for (let n = tw.nextNode(); n; n = tw.nextNode()) {
        const host = n.parentElement
        if (!host || !(n.textContent ?? '').trim() || unseen(host)) continue
        wrapRange.selectNodeContents(n)
        for (const b of Array.from(wrapRange.getClientRects())) {
          if (b.width < 1 || b.height < 1) continue
          left = Math.min(left, b.left)
          right = Math.max(right, b.right)
        }
      }
      // A control's whole box (a row menu button, not just its icon) and a
      // header's sort arrow, whose room is kept while it is hidden (it shows
      // on hover; a header never moves), are part of what a cell holds.
      for (const el of Array.from(
        cell.querySelectorAll(`${CELL_BOX}, button, [role="button"], [data-slot="sort-arrow"]`)
      )) {
        const arrow = el.getAttribute('data-slot') === 'sort-arrow'
        if (arrow ? !el.parentElement || !seen(el.parentElement) : !seen(el)) continue
        const r = el.getBoundingClientRect()
        if (r.width < 1 || r.height < 1) continue
        left = Math.min(left, r.left)
        right = Math.max(right, r.right)
      }
      return right > left ? [left, right] : null
    }
    const clips = (el: Element) => /hidden|clip/.test(getComputedStyle(el).overflowX)
    for (const root of roots) {
      const tables = Array.from(
        root.querySelectorAll('[data-slot="table-container"] table')
      ).filter(shown)
      for (const table of tables) {
        const rows = Array.from(table.querySelectorAll(':scope > tbody > tr[data-row-id]')).filter(
          shown
        )
        if (rows.length === 0) continue
        const rowName = (tr: Element) =>
          short(
            (tr.querySelector('[data-column-kind="name"]') ?? tr.querySelector('td'))?.textContent,
            30
          )
        const colName = (td: Element) => {
          const id = td.getAttribute('data-column-id') ?? ''
          const th = table.querySelector(`thead th[data-column-id="${CSS.escape(id)}"]`)
          return short(th?.textContent, 24) || id
        }
        // (a) chips of one cell on several lines, (b) a row taller than the usual row.
        const heights = rows.map((tr) => tr.getBoundingClientRect().height).sort((a, b) => a - b)
        const usual = heights[Math.floor((heights.length - 1) / 2)]
        for (const tr of rows) {
          for (const td of Array.from(tr.querySelectorAll(':scope > td'))) {
            const tops: number[] = []
            for (const chip of Array.from(td.querySelectorAll(CELL_CHIP))) {
              if (!shown(chip) || chip.parentElement?.closest(CELL_CHIP)) continue
              const r = chip.getBoundingClientRect()
              if (!tops.some((t) => Math.abs(t - r.top) < r.height / 2)) tops.push(r.top)
            }
            if (tops.length > 1)
              out.rowWrap.push(`${colName(td)} of "${rowName(tr)}": chips on ${tops.length} lines`)
            // (chipCut) a chip past a clipping box of its cell, or cut inside.
            for (const chip of Array.from(td.querySelectorAll(CELL_CHIP))) {
              if (!shown(chip)) continue
              const r = chip.getBoundingClientRect()
              let cut = ''
              for (let a: Element | null = chip.parentElement; a; a = a.parentElement) {
                if (clips(a)) {
                  const c = a.getBoundingClientRect()
                  const past = Math.round(Math.max(r.right - c.right, c.left - r.left))
                  if (past > 1) cut = `${past}px past its ${a === td ? 'cell' : 'row'}'s edge`
                  if (cut) break
                }
                if (a === td) break
              }
              if (!cut && !chip.closest('[data-slot="popover-content"]')) {
                // No clipping box at all: a chip drawn across its column's
                // edge is on top of the next column (or off the table).
                const col = td.getBoundingClientRect()
                const past = Math.round(Math.max(r.right - col.right, col.left - r.left))
                if (past > 1) cut = `${past}px past its column's edge`
              }
              if (!cut) {
                for (const el of [chip, ...Array.from(chip.querySelectorAll('*'))]) {
                  if (!shown(el) || !clips(el) || el.scrollWidth <= el.clientWidth + 1) continue
                  if (getComputedStyle(el).textOverflow === 'ellipsis') continue
                  cut = 'its text cut with no ellipsis'
                  break
                }
              }
              if (cut)
                out.chipCut.push(
                  `chip "${short(chip.textContent, 30)}" in ${colName(td)} of "${rowName(tr)}": ${cut}`
                )
            }
            // (chipOnlyOverflow) a chip list folded to its "+N" alone while
            // the cell has room for a chip (cut to its ellipsis) beside it.
            const drawn = Array.from(td.querySelectorAll(CELL_CHIP)).filter(
              (c) => shown(c) && !unseen(c) && !c.parentElement?.closest(CELL_CHIP)
            )
            if (drawn.length > 0 && drawn.every((c) => MORE_ONLY.test(c.textContent ?? ''))) {
              const cs = getComputedStyle(td)
              const inner =
                td.getBoundingClientRect().width -
                parseFloat(cs.paddingInlineStart) -
                parseFloat(cs.paddingInlineEnd)
              const ext = seenExtent(td)
              const free = Math.floor(inner - (ext ? ext[1] - ext[0] : 0))
              if (free >= CHIP_ROOM)
                out.chipOnlyOverflow.push(
                  `${colName(td)} of "${rowName(tr)}": only "${short(drawn[0].textContent, 8)}" with ${free}px free`
                )
            }
          }
          const h = tr.getBoundingClientRect().height
          if (h > usual + 4)
            out.rowWrap.push(
              `row "${rowName(tr)}" is ${Math.round(h)}px tall, the table's rows ${Math.round(usual)}px`
            )
        }
        // (columnDeadRoom) content-sized tables only.
        if (table.closest('[data-column-sizing="content"]') && rows.length >= 2) {
          const ids = Array.from(table.querySelectorAll('thead th[data-column-id]'))
            .filter((th) => shown(th))
            .map((th) => th.getAttribute('data-column-id')!)
          for (const id of ids) {
            const th = table.querySelector(`thead th[data-column-id="${CSS.escape(id)}"]`)!
            const kind = th.getAttribute('data-column-kind')
            // The row's name is the one column that flexes (decision D6): it
            // takes the room a frame has over, so its blank room is by design.
            if (kind === 'select' || kind === 'actions' || kind === 'decisions' || kind === 'name')
              continue
            const cs = getComputedStyle(th)
            const inner =
              th.getBoundingClientRect().width -
              parseFloat(cs.paddingInlineStart) -
              parseFloat(cs.paddingInlineEnd)
            if (inner < 64) continue
            let used = 0
            for (const cell of [
              th,
              ...rows.map((tr) =>
                tr.querySelector(`:scope > td[data-column-id="${CSS.escape(id)}"]`)
              ),
            ]) {
              if (!cell) continue
              const ext = seenExtent(cell)
              if (ext) used = Math.max(used, ext[1] - ext[0])
            }
            if (used / inner < 0.4 && inner - used >= 64)
              out.columnDeadRoom.push(
                `column "${short(th.textContent, 24) || id}" is ${Math.round(inner)}px wide, its content ${Math.round(used)}px`
              )
          }
        }
      }
    }

    // ---- cellClip / needlessTruncation / headerAlign: every table on the
    // page (the shared DataTable, the ui/table primitives, a raw <table>, a
    // role=table or role=grid list), owner report 2026-11-30 on /scans: ten
    // run dots then the success rate cut to one stroke ("1|") at the Recent
    // runs column's edge, the scan type cut to "Discover +..." while Name and
    // Last run had room to spare, and the run count far from its header.
    //   cellClip            what a cell draws (a text line, an icon, an
    //                       image) runs past a box of the cell that clips it
    //                       (overflow hidden or clip), and no ellipsis or
    //                       line clamp says so: the cell's own ellipsis does
    //                       not reach text inside an inline-flex or an
    //                       inline-block, so it was cut bare. Chips are
    //                       chipCut's; a scroller (auto, scroll) is not a clip
    //   needlessTruncation  a cell whose text ends in an ellipsis at its
    //                       column's edge while another column of the same
    //                       table leaves at least the missing width, and at
    //                       least 24 px, unused on every row (its widest
    //                       content and its header)
    //   headerAlign         a number column (kind `number`, or every value a
    //                       number) whose values sit at one side of the
    //                       column and its header at the other
    type Grid = { el: Element; head: Element[]; rows: Element[][] }
    const gridsOf = (root: Element): Grid[] => {
      const out: Grid[] = []
      for (const t of Array.from(root.querySelectorAll('table'))) {
        if (!seen(t)) continue
        const own = (tr: Element) => tr.closest('table') === t
        const trs = Array.from(t.querySelectorAll('tr')).filter((tr) => own(tr) && seen(tr))
        const headTr = trs.find((tr) => tr.parentElement?.tagName === 'THEAD')
        const cellsOf = (tr: Element) =>
          Array.from(tr.children).filter((c) => c.tagName === 'TD' || c.tagName === 'TH')
        // A row with a spanning cell (a group header, an empty state) does
        // not line up with the columns.
        const plain = (tr: Element) =>
          cellsOf(tr).every((c) => (c as HTMLTableCellElement).colSpan === 1)
        const rows = trs
          .filter((tr) => tr !== headTr && tr.parentElement?.tagName !== 'THEAD' && plain(tr))
          .map(cellsOf)
          .filter((r) => r.length > 0)
        out.push({ el: t, head: headTr && plain(headTr) ? cellsOf(headTr) : [], rows })
      }
      for (const g of Array.from(root.querySelectorAll('[role="table"], [role="grid"]'))) {
        if (g.tagName === 'TABLE' || !seen(g)) continue
        const rowEls = Array.from(g.querySelectorAll('[role="row"]')).filter(
          (r) => r.closest('[role="table"], [role="grid"]') === g && seen(r)
        )
        const cellsOf = (r: Element) =>
          Array.from(
            r.querySelectorAll(
              '[role="cell"], [role="gridcell"], [role="columnheader"], [role="rowheader"]'
            )
          ).filter((c) => c.closest('[role="row"]') === r)
        const headRow = rowEls.find((r) => r.querySelector('[role="columnheader"]'))
        out.push({
          el: g,
          head: headRow ? cellsOf(headRow) : [],
          rows: rowEls
            .filter((r) => r !== headRow)
            .map(cellsOf)
            .filter((r) => r.length > 0),
        })
      }
      return out
    }
    const clipsX = (el: Element) => /hidden|clip/.test(getComputedStyle(el).overflowX)
    const inlineLevel = (el: Element) => /^(inline|contents)$/.test(getComputedStyle(el).display)
    /** The box whose ellipsis or clamp would mark text of `host` as cut, if any. */
    const ellipsisBox = (host: Element, cell: Element): Element | null => {
      let a: Element | null = host
      while (a && a !== cell && inlineLevel(a)) a = a.parentElement
      if (!a) return null
      const cs = getComputedStyle(a)
      // A clamp ends in its ellipsis only where its text wraps: on one line
      // (white-space nowrap) it cuts bare.
      const clamp =
        /\d/.test(cs.webkitLineClamp) &&
        /-webkit-(inline-)?box/.test(cs.display) &&
        !/^(nowrap|pre)$/.test(cs.whiteSpace)
      const ell =
        cs.textOverflow === 'ellipsis' &&
        !/flex|grid/.test(cs.display) &&
        /hidden|clip/.test(cs.overflowX)
      return clamp || ell ? a : null
    }
    const cellName = (g: Grid, cell: Element, i: number) => {
      const th = g.head[i]
      return short(th?.textContent, 24) || cell.getAttribute('data-column-id') || `column ${i + 1}`
    }
    const rowLabel = (cells: Element[]) =>
      short(
        (
          cells.find((c) => c.getAttribute('data-column-kind') === 'name') ??
          cells.find((c) => (c.textContent ?? '').trim())
        )?.textContent,
        30
      )
    const DEAD_MIN = 24
    // The readable width a name column keeps before another column is cut
    // (column-sizing.ts TITLE_COMFORT).
    const TITLE_COMFORT_PX = 240
    const NUMBER = /^[-+−]?\d[\d.,\s]*(%|[kKmM])?$/
    const clipSeen = new Set<string>()
    for (const root of roots) {
      for (const g of gridsOf(root)) {
        const all = [g.head, ...g.rows]
        // (cellClip) a drawn piece past a clipping box of its cell.
        for (const cells of all) {
          cells.forEach((cell, i) => {
            if (!seen(cell)) return
            const pieces: { r: DOMRect; host: Element; what: string; text: boolean }[] = []
            const tw = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT)
            for (let n = tw.nextNode(); n; n = tw.nextNode()) {
              const host = n.parentElement
              if (!host || !(n.textContent ?? '').trim() || unseen(host)) continue
              if (host.closest(CELL_CHIP)) continue
              wrapRange.selectNodeContents(n)
              for (const b of Array.from(wrapRange.getClientRects()))
                if (b.width >= 1 && b.height >= 1)
                  pieces.push({ r: b, host, what: `"${short(n.textContent, 30)}"`, text: true })
            }
            for (const el of Array.from(cell.querySelectorAll('svg, img'))) {
              if (!seen(el) || el.closest(CELL_CHIP) || el.parentElement?.closest('svg')) continue
              pieces.push({
                r: el.getBoundingClientRect(),
                host: el,
                what: `a ${el.tagName.toLowerCase()}`,
                text: false,
              })
            }
            let worst: { past: number; what: string } | null = null
            for (const p of pieces) {
              // Walk out from the piece: the first box that clips it decides.
              // Its own ellipsis box (or clamp) marks the cut; what stays
              // visible past that is checked against the boxes further out.
              const ell = p.text ? ellipsisBox(p.host, cell) : null
              let left = p.r.left
              let right = p.r.right
              for (
                let a: Element | null = p.text ? p.host : p.host.parentElement;
                a;
                a = a.parentElement
              ) {
                if (clipsX(a)) {
                  const c = a.getBoundingClientRect()
                  const past = Math.round(Math.max(right - c.right, c.left - left))
                  if (past > 1 && a !== ell) {
                    if (!worst || past > worst.past) worst = { past, what: p.what }
                    break
                  }
                  left = Math.max(left, c.left)
                  right = Math.min(right, c.right)
                }
                if (a === cell) break
              }
            }
            if (worst) {
              const line = `${cellName(g, cell, i)} of "${rowLabel(cells)}": ${worst.what} cut ${worst.past}px at its cell's edge, no ellipsis`
              if (!clipSeen.has(line)) out.cellClip.push(line)
              clipSeen.add(line)
            }
          })
        }
        // Column extents: the widest drawn content of each column (header
        // included) and its inner width.
        const cols = Math.max(0, ...all.map((r) => r.length))
        if (g.rows.length === 0 || cols < 2) continue
        const colCells = (i: number) =>
          all.map((r) => r[i]).filter((c): c is Element => !!c && seen(c))
        const spare: number[] = []
        for (let i = 0; i < cols; i++) {
          const cs = colCells(i)
          if (!cs.length) {
            spare.push(0)
            continue
          }
          const box = innerBox(cs[0])
          const inner = box.right - box.left
          let used = 0
          for (const c of cs) {
            const ext = seenExtent(c)
            if (ext) used = Math.max(used, ext[1] - ext[0])
          }
          // The checkbox column holds its box only.
          const kind = cs[0].getAttribute('data-column-kind')
          spare.push(kind === 'select' ? 0 : Math.max(0, Math.floor(inner - used)))
        }
        // (needlessTruncation) an ellipsis at the column's edge while another
        // column has the missing width unused.
        const truncSeen = new Set<number>()
        for (const cells of g.rows) {
          cells.forEach((cell, i) => {
            if (truncSeen.has(i) || !seen(cell)) return
            const box = innerBox(cell)
            const tw = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT)
            for (let n = tw.nextNode(); n; n = tw.nextNode()) {
              const host = n.parentElement
              if (!host || !(n.textContent ?? '').trim() || unseen(host) || host.closest(CELL_CHIP))
                continue
              // Text that its ellipsis box really cuts.
              const eb = ellipsisBox(host, cell)
              if (!eb || /line-clamp|-webkit-box/.test(getComputedStyle(eb).display)) continue
              const er = eb.getBoundingClientRect()
              wrapRange.selectNodeContents(n)
              const cut = Array.from(wrapRange.getClientRects()).some(
                (b) => b.width >= 1 && (b.right > er.right + 1 || b.left < er.left - 1)
              )
              if (!cut) continue
              const missing = Math.ceil(eb.scrollWidth - eb.clientWidth)
              if (missing < 2) continue
              // Cut by the column, not by its own cap (a chip's 160 px).
              const rtl = getComputedStyle(eb).direction === 'rtl'
              if (rtl ? er.left > box.left + 2 : er.right < box.right - 2) continue
              // Room under DEAD_MIN is the gap a column's measuring leaves
              // (a few px of text hinting, a header's kept arrow), not room
              // another column could use.
              const donor = spare.findIndex((s, j) => j !== i && s >= missing && s >= DEAD_MIN)
              if (donor < 0) continue
              truncSeen.add(i)
              out.needlessTruncation.push(
                `${cellName(g, cell, i)} of "${rowLabel(cells)}" cut by ${missing}px while ${cellName(g, colCells(donor)[0], donor)} has ${spare[donor]}px unused`
              )
              break
            }
          })
        }
        // (cutBesideName) a cut cell beside a name column that could give
        // way: content-sized tables only (the name flexes there, D6).
        const content = !!g.el.closest('[data-column-sizing="content"]')
        const kindAt = (i: number) =>
          (g.head[i] ?? g.rows[0]?.[i])?.getAttribute('data-column-kind') ?? null
        const nameAt = content
          ? Array.from({ length: cols }, (_, i) => i).find((i) => kindAt(i) === 'name')
          : undefined
        if (nameAt !== undefined) {
          const nameCell = g.head[nameAt] ?? g.rows[0]?.[nameAt]
          const nameWidth = nameCell ? nameCell.getBoundingClientRect().width : 0
          const giveable = Math.floor(nameWidth - TITLE_COMFORT_PX)
          const besideSeen = new Set<number>()
          for (const cells of g.rows) {
            cells.forEach((cell, i) => {
              if (i === nameAt || besideSeen.has(i) || !seen(cell)) return
              const kind = kindAt(i)
              if (kind === 'name' || kind === 'asset' || kind === 'select') return
              const box = innerBox(cell)
              const tw = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT)
              for (let n = tw.nextNode(); n; n = tw.nextNode()) {
                const host = n.parentElement
                if (!host || !(n.textContent ?? '').trim() || unseen(host)) continue
                if (host.closest(CELL_CHIP)) continue
                const eb = ellipsisBox(host, cell)
                if (!eb || /line-clamp|-webkit-box/.test(getComputedStyle(eb).display)) continue
                const missing = Math.ceil(eb.scrollWidth - eb.clientWidth)
                if (missing < 2) continue
                // Cut by the column, not by its own cap.
                const er = eb.getBoundingClientRect()
                const rtl = getComputedStyle(eb).direction === 'rtl'
                if (rtl ? er.left > box.left + 2 : er.right < box.right - 2) continue
                if (giveable < Math.max(missing, DEAD_MIN)) continue
                besideSeen.add(i)
                out.cutBesideName.push(
                  `${cellName(g, cell, i)} of "${rowLabel(cells)}" cut by ${missing}px while the name column is ${Math.round(nameWidth)}px (${giveable}px over ${TITLE_COMFORT_PX})`
                )
                break
              }
            })
          }
        }
        // (headerAlign) a number column: header and values on the same side.
        const side = (cell: Element): 'start' | 'end' | 'fill' | null => {
          const ext = seenExtent(cell)
          if (!ext) return null
          const b = innerBox(cell)
          const before = ext[0] - b.left
          const after = b.right - ext[1]
          if (before <= 3 && after <= 3) return 'fill'
          const rtl = getComputedStyle(cell).direction === 'rtl'
          const startGap = rtl ? after : before
          const endGap = rtl ? before : after
          if (Math.abs(startGap - endGap) <= 4) return 'fill'
          return startGap < endGap ? 'start' : 'end'
        }
        for (let i = 0; i < cols; i++) {
          const head = g.head[i]
          if (!head || !seen(head)) continue
          const body = g.rows.map((r) => r[i]).filter((c): c is Element => !!c && seen(c))
          // A value is one text: two badges ("12" tools, "840" sensors) are
          // not the number 12840.
          const oneText = (c: Element) => {
            const texts: string[] = []
            const tw = document.createTreeWalker(c, NodeFilter.SHOW_TEXT)
            for (let n = tw.nextNode(); n; n = tw.nextNode()) {
              const v = (n.textContent ?? '').trim()
              if (v) texts.push(v)
            }
            return texts.length === 1 ? texts[0] : texts.length ? null : ''
          }
          const values = body
            .map(oneText)
            .filter((v): v is string | null => v !== '' && v !== '-' && v !== '—')
          const numeric =
            head.getAttribute('data-column-kind') === 'number' ||
            (values.length >= 2 && values.every((v) => v !== null && NUMBER.test(v)))
          if (!numeric) continue
          const h = side(head)
          if (h === null || h === 'fill') continue
          const sides = body
            .map(side)
            .filter((s): s is 'start' | 'end' => s === 'start' || s === 'end')
          if (!sides.length) continue
          const ends = sides.filter((s) => s === 'end').length
          const cellSide = ends * 2 >= sides.length ? 'end' : 'start'
          if (cellSide !== h)
            out.headerAlign.push(
              `number column "${short(head.textContent, 24) || i + 1}": header at the ${h}, values at the ${cellSide}`
            )
        }
      }
    }

    // ---- repeatedRows (audit D1): three or more rows of one list that read
    // the same once numbers, addresses and ids are taken out ("Redis
    // reachable from the internet" ten times, only the address changing).
    // The same issue belongs in one row with its count. Lists only (ul, ol,
    // role=list): a table of entities legitimately repeats its columns.
    const sameText = (s: string) =>
      s
        .toLowerCase()
        // IPv4 then IPv6 (each with an optional port), ids and hex digests,
        // then every number; what is left of an address (its dots, colons,
        // brackets) folds into the one mark
        .replace(/\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b/g, '#')
        .replace(/\[?[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}\]?(?::\d+)?/g, '#')
        .replace(/\b[0-9a-f]{8,}\b/g, '#')
        .replace(/\d+(?:[.,]\d+)*/g, '#')
        .replace(/[#.:[\]]*#[#.:[\]]*/g, '#')
        .replace(/\s+/g, ' ')
        .trim()
    const LISTS = 'ul, ol, [role="list"]'
    for (const root of roots)
      for (const list of Array.from(root.querySelectorAll(LISTS))) {
        if (!shown(list)) continue
        const rows = Array.from(list.children).filter(
          (c) => (c.tagName === 'LI' || c.getAttribute('role') === 'listitem') && shown(c)
        )
        if (rows.length < 3) continue
        let run: Element[] = []
        let key = ''
        const flush = () => {
          if (run.length >= 3)
            out.repeatedRows.push(
              `${run.length} rows read the same "${short(run[0].textContent, 60)}" at ${selectorOf(list)}`
            )
        }
        for (const r of rows) {
          const k = sameText(r.textContent ?? '')
          // A short row (a tag, a date) may repeat by design.
          if (k.replace(/[^a-z]/g, '').length < 16) {
            flush()
            run = []
            key = ''
            continue
          }
          if (k === key) run.push(r)
          else {
            flush()
            run = [r]
            key = k
          }
        }
        flush()
      }

    // ---- cardPerRow (audit D3): five or more framed boxes stacked one per
    // row, each as wide as its column and short: a list in boxes, where one
    // bordered list (a divider between rows) holds the same in less height.
    const boxedAllSides = (el: Element) => {
      const s = getComputedStyle(el)
      return (
        ['Top', 'Right', 'Bottom', 'Left'].every(
          (side) =>
            parseFloat(s.getPropertyValue(`border-${side.toLowerCase()}-width`)) >= 1 &&
            s.getPropertyValue(`border-${side.toLowerCase()}-style`) !== 'none'
        ) && parseFloat(s.borderTopLeftRadius) > 0
      )
    }
    const seenStacks = new Set<Element>()
    for (const root of roots)
      for (const parent of Array.from(root.querySelectorAll('*'))) {
        if (seenStacks.has(parent) || !shown(parent)) continue
        const kids = Array.from(parent.children).filter(shown)
        if (kids.length < 5) continue
        const pr = parent.getBoundingClientRect()
        const ps = getComputedStyle(parent)
        const inner = pr.width - parseFloat(ps.paddingLeft) - parseFloat(ps.paddingRight)
        let run = 0
        let best = 0
        let prevBottom = -Infinity
        for (const k of kids) {
          const r = k.getBoundingClientRect()
          const card =
            boxedAllSides(k) &&
            r.width >= inner * 0.9 &&
            r.height <= 200 &&
            r.top >= prevBottom - 1 &&
            !k.querySelector('table, textarea, form, [role="tablist"]')
          run = card ? run + 1 : 0
          best = Math.max(best, run)
          prevBottom = r.bottom
        }
        if (best >= 5) {
          seenStacks.add(parent)
          out.cardPerRow.push(
            `${best} framed cards stacked one per row where one list fits at ${selectorOf(parent)} "${short(kids[0].textContent, 40)}"`
          )
        }
      }

    // ---- The page anatomy kinds (UI anatomy audit 2026-11-28).
    // headerTextAction: below 640 px a page header's actions are icon squares;
    // a text button there squeezes the title. A choice trigger (a select, a
    // listbox) shows its value and is not counted.
    const CHOICE = '[role=combobox], [aria-haspopup=listbox], [data-slot="select-trigger"]'
    if (vw < 640)
      for (const root of roots)
        for (const hdr of Array.from(root.querySelectorAll('[data-slot="page-header"]'))) {
          if (!shown(hdr)) continue
          const acts = Array.from(
            hdr.querySelectorAll(
              '[data-slot="page-header-actions"] > a, [data-slot="page-header-actions"] > button, [data-slot="page-header-actions"] > * > a, [data-slot="page-header-actions"] > * > button'
            )
          )
          for (const b of acts) {
            if (!shown(b) || b.matches(CHOICE)) continue
            const r = b.getBoundingClientRect()
            const text = short((b as HTMLElement).innerText, 30)
            if (text && r.width > r.height + 8)
              out.headerTextAction.push(
                `text button "${text}" ${Math.round(r.width)}px wide in the phone page header`
              )
          }
        }
    // tileAtRest: a metric tile drawn filled (its background differs from its
    // strip's) while the address holds no filter: a tile is highlighted only
    // as the filter it applies.
    // zeroCaption: a tile that reads 0 with a caption naming a failure
    // ("0" over "Failed scans") and no number or "no"/"none" in it: the two
    // say opposite things.
    const atRest = !location.search || location.search === '?'
    const FAILURE =
      /\b(fail|failed|failing|overdue|breach|breached|expired|expiring|stale|degraded|missing|offline|error|errors|late|blocked)\b/i
    const NEGATED = /\b(no|none|zero|0|nothing|every|all)\b/i
    for (const root of roots)
      for (const strip of Array.from(root.querySelectorAll('[data-slot="metric-strip"]'))) {
        if (!shown(strip)) continue
        const sbg = getComputedStyle(strip).backgroundColor
        for (const tile of Array.from(strip.querySelectorAll('[data-slot="metric-tile"]'))) {
          if (!shown(tile)) continue
          const label = short(
            (tile.querySelector('[data-slot="metric-label"]') as HTMLElement | null)?.innerText,
            30
          )
          const bg = getComputedStyle(tile).backgroundColor
          if (atRest && !clear(bg) && bg !== sbg)
            out.tileAtRest.push(`tile "${label}" highlighted with no filter in the address`)
          const val = short(
            (tile.querySelector('[data-slot="metric-value"]') as HTMLElement | null)?.innerText,
            20
          )
          const det = short(
            (tile.querySelector('[data-slot="metric-detail"]') as HTMLElement | null)?.innerText,
            80
          )
          if (
            /^0(\s|$)/.test(val) &&
            det &&
            !/\d/.test(det) &&
            FAILURE.test(det) &&
            !NEGATED.test(det)
          )
            out.zeroCaption.push(`tile "${label}" reads 0 with the caption "${det}"`)
        }
      }

    // ---- The content-surface kinds (UI surfaces audit 2026-11-28).
    const asText = (el: Element) =>
      !!el.closest(
        'code, pre, input, textarea, [contenteditable], [data-slot="code-block"], kbd, samp, script, style, svg, [data-raw-text]'
      )
    // rawValue: a whole text that is a raw value (true, false, null,
    // undefined, NaN, [object Object]): a fact is printed in words.
    // barePronoun: a fact that is only "You" / "Bạn" with nothing around it
    // (an owner field reading "You" alone): say what it is ("Assigned to you").
    const RAW = /^(true|false|null|undefined|nan|\[object object\])$/i
    const BARE = /^(you|me|bạn|tôi)$/i
    for (const root of roots) {
      const tw = document.createTreeWalker(root, NodeFilter.SHOW_TEXT)
      for (let n = tw.nextNode(); n; n = tw.nextNode()) {
        const t = (n.textContent ?? '').trim()
        const el = n.parentElement
        if (!t || !el || asText(el)) continue
        if (RAW.test(t) && ((el as HTMLElement).innerText ?? '').trim() === t && shown(el))
          out.rawValue.push(`"${t}" printed raw at ${selectorOf(el)}`)
        if (BARE.test(t) && shown(el)) {
          // Bare when the nearest block box around it says nothing else.
          let box: Element = el
          while (box.parentElement && getComputedStyle(box).display.startsWith('inline'))
            box = box.parentElement
          if (
            ((box as HTMLElement).innerText ?? '').trim().toLowerCase() === t.toLowerCase() &&
            !el.closest(
              'button, [role=menuitem], [role=option], th, td, label, [data-slot="avatar"]'
            )
          )
            out.barePronoun.push(`"${t}" with no label at ${selectorOf(el)}`)
        }
      }
    }
    // dottedLink: a dotted underline (or a dotted bottom border on inline
    // text) reads as a broken link; a hint is HintText, an info icon.
    for (const root of roots)
      for (const el of Array.from(root.querySelectorAll('*'))) {
        const cs = getComputedStyle(el)
        const dotted =
          (/underline/.test(cs.textDecorationLine) && cs.textDecorationStyle === 'dotted') ||
          (cs.borderBottomStyle === 'dotted' &&
            parseFloat(cs.borderBottomWidth) > 0 &&
            cs.display.startsWith('inline'))
        if (dotted && ((el as HTMLElement).innerText ?? '').trim() && shown(el))
          out.dottedLink.push(
            `dotted underline on "${short((el as HTMLElement).innerText, 30)}" at ${selectorOf(el)}`
          )
      }
    // titleCutByBadge: a card title cut (an ellipsis or a clamp) while the
    // card's state badge shares its line: the badge goes under the title.
    for (const root of roots)
      for (const head of Array.from(
        root.querySelectorAll('[data-slot="queue-card-head"], [data-slot="mobile-card-head"]')
      )) {
        if (!shown(head)) continue
        const title = head.querySelector('[data-slot="queue-card-title"]') ?? head.firstElementChild
        const state = head.querySelector('[data-slot="queue-card-state"]')
        if (!title || !state || !shown(state)) continue
        const cut = [title, ...Array.from(title.querySelectorAll('*'))].some((e) => {
          const s = getComputedStyle(e)
          return (
            (e.scrollHeight > e.clientHeight + 2 &&
              (s.webkitLineClamp !== 'none' || /hidden|clip/.test(s.overflowY))) ||
            (e.scrollWidth > e.clientWidth + 2 && s.textOverflow === 'ellipsis')
          )
        })
        const tr = title.getBoundingClientRect()
        const sr = state.getBoundingClientRect()
        if (cut && sr.top < tr.bottom - 4 && sr.bottom > tr.top + 4)
          out.titleCutByBadge.push(
            `title "${short(title.textContent, 30)}" cut beside its badge "${short(state.textContent, 20)}" at ${selectorOf(head)}`
          )
      }
    // switchLabelGap: a switch and its label (label[for]) not on one line:
    // the switch sits level with its name, never a line above or below it.
    for (const root of roots)
      for (const sw of Array.from(root.querySelectorAll('[data-slot="switch"]'))) {
        if (!sw.id || !shown(sw)) continue
        const lab = document.querySelector(`label[for="${CSS.escape(sw.id)}"]`)
        if (!lab || !shown(lab)) continue
        const a = sw.getBoundingClientRect()
        const l = lab.getBoundingClientRect()
        const lh = parseFloat(getComputedStyle(lab).lineHeight) || 20
        if (
          Math.abs(a.top - l.top) > lh &&
          Math.abs((a.top + a.bottom) / 2 - (l.top + l.bottom) / 2) > lh * 0.75
        )
          out.switchLabelGap.push(
            `switch ${Math.round((a.top + a.bottom) / 2 - (l.top + l.bottom) / 2)}px off its label "${short(lab.textContent, 30)}"`
          )
      }

    // ---- The filter token kinds (filters audit 2026-11-28). A token is the
    // kit FilterSelect (`data-slot=filter-select`); the Filters sheet on a
    // phone is `data-slot=filter-sheet` and lays the toolbar's tokens out as
    // full-width fields.
    const sheets = Array.from(document.querySelectorAll('[data-slot="filter-sheet"]')).filter(shown)
    const inSheet = (el: Element) => sheets.some((s) => s.contains(el))
    for (const root of roots)
      for (const tok of Array.from(root.querySelectorAll('[data-slot="filter-select"]'))) {
        if (!shown(tok)) continue
        const trigger = tok.querySelector('button, [role=button]')
        const chevron = trigger && Array.from(trigger.querySelectorAll('svg')).pop()
        if (!trigger || !chevron) continue
        const name = nameOf(trigger)
        const box = tok.getBoundingClientRect()
        const cv = chevron.getBoundingClientRect()
        const mark = tok.querySelector('[data-slot="filter-select-clear"] svg')
        // tokenDeadRoom: empty room between the chevron and the clear
        // button's mark (the clear button stretched, its x floating away).
        if (mark) {
          const g = Math.round(
            rtlOf(tok)
              ? cv.left - mark.getBoundingClientRect().right
              : mark.getBoundingClientRect().left - cv.right
          )
          if (g > 22)
            out.tokenDeadRoom.push(`${g}px between the chevron and the clear mark of "${name}"`)
        }
        // sheetToken: in the Filters sheet a token is a field as wide as the
        // sheet's column, never a box that stops short of it.
        if (inSheet(tok) && tok.parentElement) {
          const host = tok.parentElement.getBoundingClientRect()
          if (host.width - box.width > 24)
            out.sheetToken.push(
              `token "${name}" ${Math.round(box.width)}px wide in a ${Math.round(host.width)}px sheet column`
            )
        }
      }
    // tokenTwice: with the Filters sheet open, a filter shown both in the
    // sheet and in the toolbar behind it: a filter has one place per width.
    // The toolbar behind a modal sheet is aria-hidden (the dialog hides its
    // siblings from assistive tech) but still drawn: it counts when painted.
    const drawn = (el: Element) => {
      const r = el.getBoundingClientRect()
      if (r.width < 1 || r.height < 1) return false
      for (let a: Element | null = el; a; a = a.parentElement) if (!painted(a)) return false
      return true
    }
    if (sheets.length) {
      const TOKEN = '[data-slot="filter-select"] > button, [data-slot="filter-toggle"]'
      const inside = Array.from(sheets[0].querySelectorAll(TOKEN)).filter(shown).map(nameOf)
      const outside = new Set(
        Array.from(document.querySelectorAll(TOKEN))
          .filter((el) => !inSheet(el) && drawn(el))
          .map(nameOf)
      )
      for (const n of inside)
        if (outside.has(n)) out.tokenTwice.push(`"${n}" in the Filters sheet and in the toolbar`)
    }

    // ---- stripNoCue: a tab strip that scrolls hides tabs past an edge. On a
    // mouse or trackpad the edge fade alone reads as a cut label ("rview"), so
    // a cut edge needs the strip frame's scroll button there, drawn.
    if (matchMedia('(pointer: fine)').matches) {
      for (const root of roots) {
        for (const strip of Array.from(root.querySelectorAll<HTMLElement>('[data-tab-strip]'))) {
          const sr = strip.getBoundingClientRect()
          if (sr.width < 1 || strip.scrollWidth <= strip.clientWidth + 1) continue
          const x = Math.abs(strip.scrollLeft)
          const max = strip.scrollWidth - strip.clientWidth
          const frame = strip.closest('[data-slot="tab-strip-frame"]')
          const cue = (side: 'start' | 'end') => {
            const b = frame?.querySelector<HTMLElement>(`[data-strip-scroll="${side}"]`)
            if (!b) return false
            const r = b.getBoundingClientRect()
            return r.width > 0 && r.height > 0 && getComputedStyle(b).visibility !== 'hidden'
          }
          const tabs = Array.from(strip.children)
            .map((c) => short(c.textContent, 24))
            .filter(Boolean)
          const label = `${tabs.slice(0, 3).join(' | ')}${tabs.length > 3 ? ' | ...' : ''}`
          if (x > 1 && !cue('start'))
            out.stripNoCue.push(
              `tab strip "${label}" hides tabs at its start with no scroll button`
            )
          if (max - x > 1 && !cue('end'))
            out.stripNoCue.push(`tab strip "${label}" hides tabs at its end with no scroll button`)
        }
      }
    }

    // ---- bareCounts: a tree or list whose rows end in two or more bare
    // numbers ("0 1") with nothing saying what they count: no column header
    // in the list's frame and no name on the numbers themselves.
    {
      const BARE = /^[0-9][0-9.,]*$/
      // A number is named when a word is drawn beside it ("3 endpoints"):
      // its element or that element's parent shows a letter. A hover title
      // or screen-reader text names it for some readers only.
      const LETTER = /\p{L}/u
      const drawnText = (el: Element) => {
        let t = ''
        const tw = document.createTreeWalker(el, NodeFilter.SHOW_TEXT)
        for (let n = tw.nextNode(); n; n = tw.nextNode()) {
          const h = n.parentElement
          if (h && !h.closest('.sr-only') && !hidden(h)) t += n.textContent ?? ''
        }
        return t
      }
      const named = (el: Element, row: Element) =>
        LETTER.test(drawnText(el)) ||
        (el.parentElement !== null &&
          el.parentElement !== row &&
          LETTER.test(drawnText(el.parentElement)))
      for (const root of roots) {
        const lists = Array.from(root.querySelectorAll('[role=tree],[role=treegrid],ul,ol'))
        for (const list of lists) {
          if (!shown(list)) continue
          // The header belongs to the outermost list (a tree's nested groups
          // share their tree's header), within three levels around it.
          let outer: Element = list
          for (let a = list.parentElement; a && a !== root; a = a.parentElement)
            if (a.matches('ul,ol,[role=tree],[role=treegrid]')) outer = a
          let headed = false
          for (let a = outer.parentElement, i = 0; a && i < 3; a = a.parentElement, i++)
            if (a.querySelector('[role=columnheader],[data-slot="tree-columns"],thead'))
              headed = true
          if (headed) continue
          const rows = Array.from(list.querySelectorAll(':scope > li, :scope > [role=treeitem]'))
          let bare = 0
          for (const row of rows.slice(0, 20)) {
            const nums: Element[] = []
            const w = document.createTreeWalker(row, NodeFilter.SHOW_TEXT)
            for (let n = w.nextNode(); n; n = w.nextNode()) {
              const host = n.parentElement
              const text = (n.textContent ?? '').trim()
              if (!host || !BARE.test(text) || hidden(host) || host.closest('.sr-only')) continue
              // A nested list's rows are checked as their own list.
              if (host.closest('li,[role=treeitem]') !== row) continue
              if (!named(host, row)) nums.push(host)
            }
            if (nums.length >= 2) bare++
          }
          if (bare > 0)
            out.bareCounts.push(
              `${bare} row(s) of "${short(list.getAttribute('aria-label') ?? list.textContent, 30)}" end in bare numbers with no column header`
            )
        }
      }
    }

    // ---- underPinned: a notice that stays while the page scrolls, or text
    // under a sticky or fixed layer. Last, since it scrolls the page (and puts
    // it back), and in `main` only: an overlay is measured where it opened.
    if (scope === 'main') {
      const NOTICE =
        '[role=alert],[role=status],[data-slot="alert"],[data-slot="shell-banners"] > *'
      // A toast passes over the page: it is not layout.
      const TOASTS = '[data-sonner-toaster],[data-sonner-toast]'
      const wait = (ms: number) => new Promise((r) => setTimeout(r, ms))
      const scrolls = (e: Element | null): e is Element =>
        !!e &&
        e.scrollHeight - e.clientHeight > 1 &&
        /auto|scroll/.test(getComputedStyle(e).overflowY)
      const content = document.querySelector('#content')
      const doc = document.scrollingElement ?? document.documentElement
      const scroller = scrolls(content) ? content : doc
      const inPage = scroller === doc
      const start = scroller.scrollTop
      const end = Math.max(0, scroller.scrollHeight - scroller.clientHeight)
      const go = async (top: number) => {
        if (Math.abs(scroller.scrollTop - top) < 1) return
        scroller.scrollTo({ top, behavior: 'instant' as ScrollBehavior })
        await wait(300)
      }
      type Box = { left: number; top: number; right: number; bottom: number }
      const cut = (a: Box, b: Box): Box | null => {
        const r = {
          left: Math.max(a.left, b.left),
          top: Math.max(a.top, b.top),
          right: Math.min(a.right, b.right),
          bottom: Math.min(a.bottom, b.bottom),
        }
        return r.right - r.left >= 2 && r.bottom - r.top >= 2 ? r : null
      }
      // The pinned layers (the outermost of nested ones): an inner layer is
      // drawn with the outer one.
      const pins: { el: Element; pos: string; notice: boolean }[] = []
      for (const el of Array.from(document.body.querySelectorAll('*'))) {
        const pos = getComputedStyle(el).position
        if (pos !== 'sticky' && pos !== 'fixed') continue
        if (el.closest(TOASTS) || pins.some((p) => p.el.contains(el)) || !shown(el)) continue
        const h = el.getBoundingClientRect().height
        // A notice layer: a notice, inside one, or a wrapper of one (no more
        // than 16 px taller than the notice it holds).
        const notice =
          !!el.closest(NOTICE) ||
          Array.from(el.querySelectorAll(NOTICE)).some(
            (n) => shown(n) && n.getBoundingClientRect().height >= h - 16
          )
        pins.push({ el, pos, notice })
      }
      const view = scroller.getBoundingClientRect()
      const port: Box = inPage
        ? { left: 0, top: 0, right: window.innerWidth, bottom: window.innerHeight }
        : view
      // The edge a layer sits at, from where it is drawn in the scroller's
      // window.
      const edgeOf = (r: DOMRect) =>
        r.top + r.height / 2 < (port.top + port.bottom) / 2 ? 'top' : 'bottom'
      const pinRange = document.createRange()
      // The part of a text drawn on screen: cut to every ancestor that clips
      // (overflow other than visible) and to the window.
      const visibleBox = (n: Text, r: DOMRect): Box | null => {
        let b: Box | null = cut(r, {
          left: 0,
          top: 0,
          right: window.innerWidth,
          bottom: window.innerHeight,
        })
        for (
          let a = n.parentElement;
          a && b && a !== document.documentElement;
          a = a.parentElement
        ) {
          const s = getComputedStyle(a)
          if (s.overflowX === 'visible' && s.overflowY === 'visible') continue
          b = cut(b, a.getBoundingClientRect())
        }
        return b
      }
      const TABLE = 'table,[role=table],[role=grid]'
      const under = new Map<string, { text: string; n: number }>()
      const covered = (where: string, active: (notice: boolean, r: DOMRect) => boolean) => {
        const layers = pins
          .map((p) => ({ ...p, r: p.el.getBoundingClientRect() }))
          .filter((p) => active(p.notice, p.r))
        if (!layers.length) return
        for (const root of roots) {
          const tw = document.createTreeWalker(root, NodeFilter.SHOW_TEXT)
          for (let n = tw.nextNode() as Text | null; n; n = tw.nextNode() as Text | null) {
            const text = short(n.textContent)
            const host = n.parentElement
            if (!text || !host) continue
            pinRange.selectNodeContents(n)
            const r = pinRange.getBoundingClientRect()
            if (r.width < 1 || r.height < 1) continue
            const hits = layers.filter((p) => !p.el.contains(host) && cut(r, p.r))
            if (!hits.length || hidden(host)) continue
            const vis = visibleBox(n, r)
            if (!vis) continue
            for (const p of hits) {
              const o = cut(vis, p.r)
              if (!o) continue
              const table = p.el.closest(TABLE) ?? (p.el.matches('thead,tr,th,td') ? p.el : null)
              if (table && table.contains(host)) continue
              const at = document.elementFromPoint((o.left + o.right) / 2, (o.top + o.bottom) / 2)
              if (!at || !(at === p.el || p.el.contains(at))) continue
              const key = `under ${selectorOf(p.el)} (${p.pos}, ${where})`
              const g = under.get(key)
              if (g) g.n++
              else under.set(key, { text, n: 1 })
            }
          }
        }
      }
      const notices = () =>
        Array.from(document.querySelectorAll(NOTICE)).filter(
          (n) => !n.closest(TOASTS) && !n.closest('header,nav,[data-slot="sidebar"]') && shown(n)
        )
      await go(0)
      const moved = end >= 20
      // At the top, text under a layer at the top edge stays there; on a page
      // that does not scroll, under any layer.
      covered('at the top', (_, r) => !moved || edgeOf(r) === 'top')
      const before = new Map(notices().map((n) => [n, n.getBoundingClientRect()]))
      if (moved) {
        const by = Math.min(end, Math.round(window.innerHeight * 0.6))
        await go(by)
        covered('scrolled', (notice) => notice)
        if (scroller.scrollTop >= 20) {
          const view2 = scroller.getBoundingClientRect()
          const stays: Element[] = []
          for (const [n, r0] of before) {
            if (!n.isConnected || !shown(n)) continue
            const r = n.getBoundingClientRect()
            // Moved far less than the page did (a sticky notice moves until
            // it sticks).
            if (Math.abs(r.top - r0.top) >= scroller.scrollTop / 2) continue
            if (!inPage && !scroller.contains(n)) {
              // Outside the scroller: directly above it, in its column.
              const across = Math.min(r.right, view2.right) - Math.max(r.left, view2.left)
              if (r.bottom > view2.top + 2 || r.width < view2.width / 2 || across < r.width / 2)
                continue
            } else {
              // Inside it: only a notice pinned itself stays put.
              let pin: Element | null = null
              for (let a: Element | null = n; a && !pin; a = a.parentElement) {
                const pos = getComputedStyle(a).position
                if (pos === 'sticky' || pos === 'fixed') pin = a
              }
              if (!pin || pin.getBoundingClientRect().height > r.height + 16) continue
            }
            stays.push(n)
          }
          for (const n of stays)
            if (!stays.some((o) => o !== n && o.contains(n)))
              out.underPinned.push(
                `notice "${short(n.textContent)}" stays while the page scrolls at ${selectorOf(n)}`
              )
        }
        await go(end)
        covered('at the end', (_, r) => edgeOf(r) === 'bottom')
      }
      for (const [key, { text, n }] of under)
        out.underPinned.push(`"${text}" ${key}${n > 1 ? ` (${n} texts)` : ''}`)
      scroller.scrollTo({ top: start, behavior: 'instant' as ScrollBehavior })
      await wait(100)
    }

    // ---- unfilledPlaceholder: visible text that still holds a `{name}`
    // placeholder of its catalog string ("Imports choose it as format
    // {format}.", audit 2026-11-27 D5). Text in code, a field's value or an
    // editor is data, not a sentence of the page.
    for (const root of roots) {
      const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT)
      for (let n = walker.nextNode(); n; n = walker.nextNode()) {
        const text = n.textContent ?? ''
        const m = text.match(/\{[a-z][a-zA-Z_]*\}/)
        if (!m) continue
        const el = n.parentElement
        if (!el || !shown(el)) continue
        if (el.closest('code, pre, kbd, samp, textarea, [contenteditable], [data-raw-text]'))
          continue
        out.unfilledPlaceholder.push(`"${short(text, 60)}" shows ${m[0]} at ${selectorOf(el)}`)
      }
    }

    // ---- phoneTable: on a phone (480 px and narrower), a table wider than
    // the box that shows it (it scrolls sideways) or a cell taller than three
    // lines (names broken into stacks): the list needs its phone card layout
    // (audit 2026-11-27 D9: sensor products, scope letters).
    if (vw <= 480) {
      for (const root of roots) {
        for (const table of Array.from(root.querySelectorAll('table'))) {
          if (!shown(table)) continue
          const tr = table.getBoundingClientRect()
          let frame: Element | null = table.parentElement
          while (frame && frame !== root && !isScroller(frame)) frame = frame.parentElement
          const room = frame && frame !== root ? frame.clientWidth : root.clientWidth
          if (tr.width > room + 4) {
            out.phoneTable.push(
              `table ${Math.round(tr.width)}px wide in ${Math.round(room)}px at ${selectorOf(table)}`
            )
            continue
          }
          for (const cell of Array.from(table.querySelectorAll('td'))) {
            if (!shown(cell)) continue
            const cs = getComputedStyle(cell)
            const line = parseFloat(cs.lineHeight) || parseFloat(cs.fontSize) * 1.4
            const inner =
              cell.getBoundingClientRect().height -
              parseFloat(cs.paddingTop) -
              parseFloat(cs.paddingBottom)
            if (inner > line * 3 + 2) {
              out.phoneTable.push(
                `cell "${short(cell.textContent, 30)}" ${Math.round(inner)}px tall (over 3 lines) at ${selectorOf(table)}`
              )
              break
            }
          }
        }
      }
    }

    // ---- toolbarFields / unlabelledField (owner report 2026-11-30: on
    // /scope/domain-proof an unlabelled "example.com" add field sat on its
    // own row above "Search domains", two look-alike boxes, one adds and one
    // filters). A text field is an input that takes typed text, or a textarea;
    // read-only and disabled fields show a value and are left out.
    const TEXT_TYPES = new Set(['', 'text', 'search', 'email', 'url', 'tel', 'password', 'number'])
    const isTextField = (el: Element) => {
      if (el instanceof HTMLTextAreaElement) return !el.readOnly && !el.disabled
      if (!(el instanceof HTMLInputElement)) return false
      return TEXT_TYPES.has(el.type) && !el.readOnly && !el.disabled
    }
    const hasText = (el: Element | null) => !!el && shown(el) && !!short(el.textContent)
    // A search box: the list search, a type=search field or a command
    // palette input, named for assistive technology, with a search icon
    // drawn beside it (within its wrapper).
    // A search box: a field named for assistive technology (aria-label or
    // aria-labelledby) with a search icon drawn inside its field, the mark
    // that tells a sighted person it filters (the list search, a command
    // palette, a picker's search). The icon is decorative (aria-hidden), so
    // it is found by its box, not by `shown` (which leaves aria-hidden
    // content out).
    const isSearchBox = (el: HTMLInputElement | HTMLTextAreaElement) => {
      const named = !!(el.getAttribute('aria-label') || el.getAttribute('aria-labelledby'))
      if (!named || el instanceof HTMLTextAreaElement) return false
      // A borderless input draws its field with its wrapper (a command
      // palette's input row): the wrapper's box is the field then.
      const ecs = getComputedStyle(el)
      const borderless = ['Top', 'Right', 'Bottom', 'Left'].every(
        (side) => parseFloat(ecs.getPropertyValue(`border-${side.toLowerCase()}-width`)) === 0
      )
      const f = (borderless && el.parentElement ? el.parentElement : el).getBoundingClientRect()
      const inside = (g: Element) => {
        const r = g.getBoundingClientRect()
        const cs = getComputedStyle(g)
        if (r.width < 8 || r.height < 8 || cs.visibility === 'hidden' || cs.display === 'none')
          return false
        const cx = (r.left + r.right) / 2
        const cy = (r.top + r.bottom) / 2
        return cx >= f.left && cx <= f.right && cy >= f.top && cy <= f.bottom
      }
      for (let a = el.parentElement, i = 0; a && i < 3; a = a.parentElement, i++)
        if (Array.from(a.querySelectorAll('svg')).some(inside)) return true
      return false
    }
    const visiblyLabelled = (el: HTMLInputElement | HTMLTextAreaElement) => {
      if (Array.from(el.labels ?? []).some(hasText)) return true
      const ids = (el.getAttribute('aria-labelledby') ?? '').split(/\s+/).filter(Boolean)
      return ids.some((id) => hasText(document.getElementById(id)))
    }
    for (const root of roots) {
      for (const bar of Array.from(root.querySelectorAll('[data-slot="list-toolbar"]'))) {
        const fields = Array.from(bar.querySelectorAll('input, textarea')).filter(
          (f) => isTextField(f) && shown(f)
        )
        if (fields.length > 1)
          out.toolbarFields.push(
            `${fields.length} text fields in one list toolbar (${fields.map((f) => `"${nameOf(f)}"`).join(', ')}) at ${selectorOf(bar)}`
          )
      }
      for (const f of Array.from(root.querySelectorAll('input, textarea'))) {
        if (!isTextField(f) || !shown(f)) continue
        const field = f as HTMLInputElement | HTMLTextAreaElement
        if (visiblyLabelled(field) || isSearchBox(field)) continue
        out.unlabelledField.push(
          `field "${nameOf(field) || '(no name)'}" has no visible label at ${selectorOf(field)}`
        )
      }
    }

    // ---- pageDeadRoom: from 1440 px, the page's content ends in one corner.
    if (scope === 'main' && vw >= 1440) {
      const stack = document.querySelector('[data-slot=page-stack]')
      // Every page shares one frame (frameEdges), a form page too. A tab
      // strip's full-width rule is not content; the panel under it is (a
      // tabbed page was skipped whole while its Tabs root was skipped).
      if (stack && shown(stack)) {
        const sb = stack.getBoundingClientRect()
        const SKIP = new Set(['page-header', 'page-tabs'])
        const STRIP =
          '[data-slot=tabs-list], [data-slot=tab-strip-frame], [data-slot=page-tabs], [role=tablist]'
        // A transparent wrapper (display: contents, a ListSettle group) has
        // no box: its children are the stack's blocks.
        const flat = (els: Element[]): Element[] =>
          els.flatMap((c) =>
            getComputedStyle(c).display === 'contents' ? flat(Array.from(c.children)) : [c]
          )
        const blocks = flat(Array.from(stack.children)).filter(
          (c) => shown(c) && !SKIP.has(c.getAttribute('data-slot') ?? '')
        )
        // Nothing to lay out yet: the page's data part is an empty state (a
        // filter row or a tab strip may stand above it), and no block holds a
        // table, a chart, a card or a metric strip.
        const EMPTY = '[data-slot=empty-state], [data-slot=queue-empty]'
        const onlyEmpty =
          blocks.some((b) => b.matches(EMPTY) || !!b.querySelector(EMPTY)) &&
          !blocks.some((b) =>
            b.querySelector('table, canvas, [data-slot=card], [data-slot=metric-strip]')
          )
        // What paints: text, a border, a fill, media and controls.
        const paints = (el: Element) => {
          const cs = getComputedStyle(el)
          if (cs.visibility === 'hidden' || Number(cs.opacity) === 0) return false
          if (/^(IMG|SVG|CANVAS|VIDEO|INPUT|TEXTAREA|SELECT|BUTTON|TABLE)$/i.test(el.tagName))
            return true
          if (cs.backgroundColor !== 'rgba(0, 0, 0, 0)' && cs.backgroundColor !== 'transparent')
            return true
          if (
            ['Top', 'Right', 'Bottom', 'Left'].some(
              (side) => parseFloat(cs.getPropertyValue(`border-${side.toLowerCase()}-width`)) > 0
            )
          )
            return true
          return Array.from(el.childNodes).some(
            (n) => n.nodeType === Node.TEXT_NODE && (n.textContent ?? '').trim() !== ''
          )
        }
        if (!onlyEmpty && sb.width > 0) {
          let right = -Infinity
          let height = 0
          let looked = 0
          for (const b of blocks) {
            const bb = b.getBoundingClientRect()
            height += bb.height
            const all = [b, ...Array.from(b.querySelectorAll('*'))]
            for (const el of all) {
              if (++looked > 6000) break
              const r = el.getBoundingClientRect()
              if (r.width < 1 || r.height < 1 || el.closest(STRIP) || !paints(el)) continue
              right = Math.max(right, Math.min(r.right, sb.right))
            }
          }
          const used = (right - sb.left) / sb.width
          if (height >= 200 && Number.isFinite(right) && used < 0.75) {
            out.pageDeadRoom.push(
              `content ends at ${Math.round(used * 100)}% of the page (${Math.round(right - sb.left)} of ${Math.round(sb.width)} px)`
            )
          }
        }
      }
    }

    // What draws a frame: a border on a side or the top, or a fill.
    const paintsFrame = (el: Element) => {
      const cs = getComputedStyle(el)
      if (cs.backgroundColor !== 'rgba(0, 0, 0, 0)' && cs.backgroundColor !== 'transparent')
        return true
      return ['top', 'right', 'left'].some(
        (side) =>
          parseFloat(cs.getPropertyValue(`border-${side}-width`)) > 0 &&
          cs.getPropertyValue(`border-${side}-style`) !== 'none'
      )
    }
    const blockLabel = (el: Element) =>
      el.getAttribute('data-slot') || `${el.tagName.toLowerCase()} "${short(el.textContent, 30)}"`

    // ---- edgeDisagree: from 1440 px, a framed block short of its column's end.
    if (scope === 'main' && vw >= 1440) {
      const columns = Array.from(
        document.querySelectorAll(
          '[data-slot=page-stack], [data-slot=settings-column], [data-slot=settings-section-body]'
        )
      ).filter(shown)
      for (const col of columns) {
        const cb = col.getBoundingClientRect()
        for (const child of Array.from(col.children)) {
          if (!shown(child)) continue
          const cs = getComputedStyle(child)
          if (cs.display.startsWith('inline') || cs.position === 'fixed') continue
          // A paragraph wraps at the reading measure by design, fill or not.
          if (child.matches('button, a, p, [data-slot=page-header], [data-slot=empty-state]'))
            continue
          // The block itself, or the one box a wrapper holds.
          const only = child.children.length === 1 ? child.children[0] : null
          const frame = paintsFrame(child)
            ? child
            : only && shown(only) && paintsFrame(only)
              ? only
              : null
          if (!frame) continue
          const r = frame.getBoundingClientRect()
          const short_ = cb.right - r.right
          if (r.width >= 160 && short_ > 16)
            out.edgeDisagree.push(
              `"${blockLabel(frame)}" ends ${Math.round(short_)} px before its column (${Math.round(r.right - cb.left)} of ${Math.round(cb.width)} px)`
            )
        }
      }
    }

    // ---- noticeOffColumn: from 1024 px, a shell notice off the page's column.
    if (scope === 'main' && vw >= 1024) {
      const stack = document.querySelector('[data-slot=page-stack]')
      if (stack && shown(stack)) {
        const sb = stack.getBoundingClientRect()
        const notices = Array.from(
          document.querySelectorAll(
            '[data-slot=shell-notice], [data-slot=shell-banners], [data-slot=page-notice-frame]'
          )
        ).flatMap((host) =>
          Array.from(host.querySelectorAll('[role=alert], [role=status], [data-slot=alert]'))
        )
        for (const n of new Set(notices)) {
          if (!shown(n) || !paintsFrame(n) || stack.contains(n)) continue
          const r = n.getBoundingClientRect()
          if (Math.abs(r.left - sb.left) > 2 || Math.abs(r.right - sb.right) > 2)
            out.noticeOffColumn.push(
              `notice "${short(n.textContent, 30)}" spans ${Math.round(r.left)}..${Math.round(r.right)} px, the page ${Math.round(sb.left)}..${Math.round(sb.right)} px`
            )
        }
      }
    }

    // ---- frameEdges: from 1440 px, the page off the shell's one page frame.
    if (scope === 'main' && vw >= 1440) {
      const content = document.querySelector('#content')
      if (content && shown(content)) {
        const cr = content.getBoundingClientRect()
        // The frame: the content column's inner box less the page gutter
        // (PAGE_GUTTER, 24 px from 640 px): the same two edges on every page.
        const gutter = 24
        const left = cr.left + content.clientLeft + gutter
        const right = cr.left + content.clientLeft + content.clientWidth - gutter
        const edges = (el: Element, what: string) => {
          const r = el.getBoundingClientRect()
          if (Math.abs(r.left - left) > 2 || Math.abs(r.right - right) > 2)
            out.frameEdges.push(
              `${what} spans ${Math.round(r.left)}..${Math.round(r.right)} px, the page frame ${Math.round(left)}..${Math.round(right)} px`
            )
        }
        const stack = content.querySelector('[data-slot=page-stack]')
        if (!stack || !shown(stack)) {
          if (content.querySelector('h1, table, form, [data-slot=empty-state]'))
            out.frameEdges.push('no page stack: the page draws a frame of its own')
        } else {
          edges(stack, 'page')
          const header = stack.querySelector(':scope > [data-slot=page-header]')
          if (header && shown(header)) edges(header, 'page header')
        }
      }
    }

    const frameRoot = document.querySelector('main') ?? document.body
    // ---- narrowCanvas: from 1440 px, a chart or diagram in a corner of its card.
    if (scope === 'main' && vw >= 1440) {
      const framed = (el: Element) => {
        const cs = getComputedStyle(el)
        return (
          (cs.backgroundColor !== 'rgba(0, 0, 0, 0)' && cs.backgroundColor !== 'transparent') ||
          (parseFloat(cs.borderLeftWidth) > 0 && parseFloat(cs.borderRightWidth) > 0)
        )
      }
      for (const el of Array.from(
        frameRoot.querySelectorAll(':is(svg, canvas, .react-flow):not(svg *, .react-flow *)')
      )) {
        if (!shown(el)) continue
        const r = el.getBoundingClientRect()
        if (r.width < 200 || r.height < 120) continue
        let card: Element | null = null
        for (let p = el.parentElement; p && p !== frameRoot; p = p.parentElement)
          if (framed(p) && p.getBoundingClientRect().width > 300) {
            card = p
            break
          }
        if (!card) continue
        const cs = getComputedStyle(card)
        const inner =
          card.getBoundingClientRect().width -
          parseFloat(cs.paddingLeft) -
          parseFloat(cs.paddingRight) -
          parseFloat(cs.borderLeftWidth) -
          parseFloat(cs.borderRightWidth)
        if (inner > 0 && r.width < 0.7 * inner && inner - r.width > 200)
          out.narrowCanvas.push(
            `${el.tagName.toLowerCase()} ${Math.round(r.width)} px in a ${Math.round(inner)} px card (${Math.round((1 - r.width / inner) * 100)}% empty) at ${selectorOf(el)}`
          )
      }
    }

    // ---- narrowTable: from 1440 px, a table that stops short of its frame.
    if (scope === 'main' && vw >= 1440) {
      for (const t of Array.from(frameRoot.querySelectorAll('table'))) {
        if (!shown(t) || !t.parentElement) continue
        const r = t.getBoundingClientRect()
        const p = t.parentElement
        const cs = getComputedStyle(p)
        const inner = p.clientWidth - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight)
        if (inner > 400 && r.width < 0.9 * inner)
          out.narrowTable.push(
            `table ${Math.round(r.width)} px in a ${Math.round(inner)} px frame at ${selectorOf(t)}`
          )
      }
    }
    for (const k of Object.keys(out) as (keyof typeof out)[]) out[k] = [...new Set(out[k])]
    return out
  }, scope)
  return {
    ...found,
    ...(await findTextClasses(page, { scope })),
    ...(await findTextSizes(page, { scope })),
    ...(await findHeaderGaps(page, { scope })),
  }
}
