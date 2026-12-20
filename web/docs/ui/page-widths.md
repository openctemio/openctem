# Page widths: one width system for wide screens

> **Revised 2026-12-20: one page frame.** On a 1920 px screen a settings page in a centred column
> (left edge about 394 px, right edge about 1738 px) sat beside a full-width one (left edge about
> 280 px, right edge about 1873 px): moving between the two, the header and the content jumped. Every
> page now uses the same frame, the main area between the page gutters; `data-page-width` only
> changes the layout inside it (the settings heading column, the row rule below). Paragraphs keep the
> one reading measure (`--measure`), so long text never runs the frame's width. A very wide settings
> row (80rem and more) keeps its text at 52rem with the control right after it. The "Decision" below
> is the earlier record; its centred `form`, `wide` and `prose` columns are gone.

Decision record for the "Page widths" rules in `web/docs/ui-style-contract.md` (Sizes). The values and
the rules live there; this note says why.

## Problem

On a 1920 px screen many pages looked lost in empty space. A settings page stopped about 1050 px from
the content's left edge and left about 550 px empty on the right. Inside the page, blocks ended at
different places: a radio option's description wrapped near 560 px, a section description near 470 px,
the section rules and buttons near 1050 px, and the vulnerability data notice under the page ran the
whole main width (about 1600 px). Each part had its own cap (`max-w-[58ch]`, `max-w-prose`,
`max-w-2xl`, `2xl:max-w-4xl`, `max-w-settings`), and the reading measure was set in `ch`, so a 12 px
hint and a 14 px paragraph wrapped at different widths.

Measured on develop with a scratch dev server and a mock API, at 1280, 1440, 1920 and 2560 px:

| Page type                         | Before at 1920 px                                               |
| --------------------------------- | --------------------------------------------------------------- |
| Lists, queues, tables             | Full width (fine).                                              |
| Dashboard                         | Full width, widgets packed three or four to a row (fine).       |
| Record pages                      | Own grid: panel capped at 90rem with the rail beside it (fine). |
| Settings, account pages           | 64rem column at the left, about a third of the width empty.     |
| Editors (finding, template)       | Centred 72rem.                                                  |
| Access denied, callback, activate | Ad-hoc caps from 36rem to 42rem, some centred, some not.        |
| Shell notices                     | Their own gutter (8 px off the page) and the full width.        |

## Common practice

Admin and security consoles converge on the same split: lists, tables and dashboards use the whole
width; settings and forms use one capped column, usually centred in the area beside the navigation;
long settings pages on a wide screen put each section's title and description in a narrow column beside
its fields; paragraphs keep a reading measure; banners line up with the page content rather than with
the window.

## Decision

- Four page widths on the outer `PageStack`: `full` (default), `form`, `wide` and `prose`. The rules
  are CSS in `globals.css`, keyed on `data-page-width`, so every page and the shell's notices read the
  same declaration and no page sets a `max-w-*`.
- `form` is centred. A start-aligned column leaves one empty strip on the right that grows with the
  screen; centred, the room is shared and the page reads as placed on purpose. The account area
  and the editors were already centred.
- `form` grows on a wide main area (from 88rem, a 1920 px screen with the sidebar) by a 18rem heading
  column: each settings section's title, description and actions stand beside its rows. The rows keep
  64rem, so a switch stays near its label, and the page uses 84rem of the screen instead of 64rem.
- One reading measure, 40rem, in rem rather than `ch`, so every text size wraps at the same edge. It
  is one base-layer rule; the per-paragraph caps are removed.
- A notice is as wide as its column. Its sentences run up to 60rem (the widest line the layout matrix
  allows on a wide screen).
- The shell's notices use the page's gutter (`PAGE_GUTTER`) and the page's column (`ShellNoticeFrame`,
  `page-notice-frame`), found through `data-page-root` with `:has()`, so no state is passed between
  the page and the shell and nothing moves after the first paint.

## Left out

- The record page grid (`DETAIL_GRID`) keeps its own panel and rail widths: it already uses the width
  and has its own rules.
- Dialogs, sheets and popups keep their `size` scale.
- Entry pages without the app shell keep `max-w-entry`.
- Pages are not given more columns by force: a list that is full width but shows few columns is a
  column-sizing question for the table, not a page width.
