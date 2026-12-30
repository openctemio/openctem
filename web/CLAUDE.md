# UI Project - Next.js 16 Application

> Essential rules and conventions. Detailed guides in [`.claude/`](.claude/) directory.

## Project Overview

This is `web/` in the `openctemio/openctem` monorepo (imported 2026-10-02 from
`openctemio/ui`, now archived; its tags are kept as `ui/v*`, history only). The
Go API is `../server/` (see `../server/CLAUDE.md`); rules that span both are in
`../CLAUDE.md`. API wire types are generated, not hand-written, and not
committed: `src/lib/api/generated/api.types.ts` (from
`../server/api/openapi/swagger.yaml`) and `src/config/api-route-permissions.json`
(from the API route table) are written by `make generate` at the repository
root (needs Go and Node; `make generate-docker` needs only Docker). `npm run
dev/build/type-check/lint/test` stop with that hint when they are missing.
API and web release together on one `vX.Y.Z` tag.

Next.js 16 dashboard with English and Vietnamese catalogs (`useTranslation()`;
strings without a key render in English), RTL-ready direction handling, Zustand
auth, and shadcn/ui.

**Status**: Production-ready | TypeScript strict | Turbopack
(React Compiler is NOT currently enabled — see Tech Stack)

**Multi-tenant**: Backend enforces `WHERE tenant_id = ?` on all queries. JWT includes tenant context automatically. Never attempt cross-tenant API access.

---

## Tech Stack

- **Next.js 16** (App Router, Turbopack, Server Components, `proxy.ts` replaces `middleware.ts`)
- **React 19** with Server Components. NOTE: the React Compiler is **not enabled**
  yet (`next.config.ts` leaves it off; `babel-plugin-react-compiler` is an unused
  devDependency). Manual memoization (`useMemo`/`useCallback`) is therefore
  **load-bearing — do not strip it**. To enable the compiler, wire `reactCompiler`
  in `next.config.ts` and verify the build, then memoization becomes optional.
- **TypeScript** strict mode, no `any` (use `unknown`)
- **shadcn/ui** + Tailwind CSS + CVA + `cn()` utility
- **Zustand** for global state (auth), **React Context** for UI state (theme, direction, layout)
- **React Hook Form + Zod** for forms, **SWR** for API caching
- **ESLint + Prettier**, path alias `@/*` → `./src/*`

---

## Project Structure

```
src/
├── app/                    # App Router (route groups: (auth), (dashboard))
├── config/                 # App-level config (sidebar, etc.)
├── features/[name]/        # Business logic (components/, actions/, schemas/, types/, hooks/, lib/)
├── components/             # Shared components (ui/ = shadcn, layout/)
├── context/                # React Context providers
├── stores/                 # Zustand stores
├── lib/                    # Utilities
├── hooks/                  # Global hooks
├── types/                  # Global types
└── assets/                 # Static assets
src/proxy.ts                # Next.js 16 Proxy (auth redirect, locale, CSP nonce)
```

See [architecture.md](.claude/architecture.md) for details.

---

## TDD — Write Tests First

**CRITICAL:** For new features: Research → Write tests first (all edge cases) → Implement → All tests pass.

- Component tests, integration tests, E2E tests, accessibility tests
- `npm test`, `npm test -- --watch`, `npm test -- --coverage`

---

## MANDATORY: Quality Checks

```bash
npm run validate    # type-check + lint (run before every commit)
npm run build       # Full build to catch remaining issues
```

Git hooks live in the repository root's `.githooks/` (there is no Husky). They are
enabled by `make hooks` / `make setup` at the root, and also by `npm ci` here
(the `prepare` script sets `core.hooksPath`). When `web/` files are staged,
`.githooks/pre-commit` runs `npm run type-check` and `lint-staged` (ESLint
`--fix` + Prettier on staged files); `.githooks/commit-msg` rejects AI
attribution lines.

---

## Core Conventions

### Imports — always `@/*` alias

```tsx
import { Button } from '@/components/ui/button' // GOOD
import { Button } from '../../components/ui/button' // BAD
```

### File Naming

```
Components: user-card.tsx    Actions: user-actions.ts    Schemas: user.schema.ts
Types: user.types.ts         Hooks: use-user.ts
```

### Component Types

- **Server Component** (default) — no directive, can `await` data
- **Client Component** — `"use client"` for hooks, events, browser APIs
- **Server Action** — `"use server"` for mutations, call `revalidatePath` after

### Features

Create a `src/features/[name]/` folder when: 2+ related components, distinct business domain, could be independent module.

### Shared components first

Fix a UI defect everywhere it occurs: `git grep` the pattern, fix the shared
component or extract one and migrate every caller in the same PR. Dialogs use
the frame in `components/ui/dialog.tsx` (`size` + `DialogHeader` /
`DialogBody` / `DialogFooter`, no ad-hoc `max-h`/`overflow`/`max-w`). Full
checklist: the `web-change` skill in the repository root `.claude/skills/`.

### Styling

- Before framing a figure or animating a line, read
  [docs/ui/visual-style.md](docs/ui/visual-style.md): when to use each pattern and
  which component gives it. A new pattern is written there first.
- Sizes (control heights, type roles, spacing, density, radii) are listed once, in
  "Sizes" at the top of [docs/ui-style-contract.md](docs/ui-style-contract.md); a test keeps it equal to the theme.
- Pages do not restyle kit controls: add a variant to the kit instead. Sizes and
  colours come from the tokens in `src/styles/theme.css` through
  `src/components/ui`; page and feature code never passes a height, padding,
  text size or colour to `Button`, `Input`, `SelectTrigger`, `ListSearch`,
  `TabsTrigger` or `Badge` (`kit-restyle-ratchet.test.ts`, baseline only goes
  down). Every control in a row has one height (page-rhythm `probeRowMix`).
- `cn()` for conditional classes, shadcn/ui variants, Tailwind utilities
- Mobile-first, CSS variables for theming
- **NO emoji in code/JSX** — use text or icon components (lucide-react)

### State Management

- **Zustand** → global (auth): `useAuthStore()`
- **Context** → UI (theme, direction, layout, search): `useTheme()`, `useDirection()`

### i18n

- Locales: `en`, `vi` (`supportedLocales`) | RTL (direction only, none shipped): `ar`, `he`, `fa`, `ur`
- Client: `const { t } = useTranslation()` from `@/context/i18n-provider`
- Every new key goes into both `src/lib/i18n/dictionaries/en/<namespace>.json` and `vi/<namespace>.json` in the same PR (namespace = the key's first segment; a new namespace is imported in `dictionaries/en.ts` and `dictionaries/vi.ts`); keys stay sorted (`node web/scripts/i18n-json.mjs sort`), and the catalogs merge key by key (driver enabled by `make hooks` / `npm ci`)
- Server: `(await headers()).get('x-locale') || 'en'`
- See [i18n.md](.claude/i18n.md) for complete guide

### Data Fetching

- Reads and mutations go through the API client (`src/lib/api/client.ts`) from client components: SWR for reads (shared config in `src/lib/swr-config.tsx`), `mutate()` to invalidate after mutations (`src/lib/swr-mutate.ts`)
- Server Actions (`'use server'`) are used only for the sign-in, account-space and SSO flows that set cookies (`src/features/auth/actions/`, `src/features/sso/actions/`), not for ordinary data
- Always paginate list endpoints (`page` + `per_page` on most lists; check the endpoint)
- Typed search (search boxes, pickers, filter-as-you-type) reaches a request only as
  `useSearchQuery(input).term` (`src/hooks/use-search-query.ts`: 300 ms debounce, 2-char
  minimum, IME composition, hidden tab, 429 Retry-After) or through `useListParams`
  (`apiParams.q` / `searchTerm`). `search-query-guard.test.ts` fails on raw input state in a
  request and on `useDebounce` for a search value.

### Validation

- Zod schemas for all server-side validation
- Server Actions return `{ success: boolean, error?: string, data?: T }`
- Every route group needs `error.tsx`
- Toast via `sonner`

---

## Auth Flow

```
Unauthenticated → /login → No Tenant → /onboarding/create-team → Dashboard
```

`/onboarding/create-team` shows the create-team form only when the API allows
self-service organizations (`tenant_creation_mode` on `GET /auth/providers`).
Under the `admin_only` policy (always, with the default `SIGNUP_MODE=disabled`) it tells the user to ask their
administrator or open their invitation link; every "Create team" button hides
(`useCanCreateOrganization`). A platform administrator is told to use the
platform console, which is a separate app in `console/` (its own site and
image; `npm run dev:console`, port 3001). The tenant app has no console route,
never imports console code (ESLint `no-restricted-imports`, `console/src/__tests__/app-split.test.ts`)
and refuses to proxy `/api/v1/admin`.

After auth changes, leave the page with `navigateAfterSessionChange` (`src/lib/session-navigation.ts`: a full page load, same-origin paths, one-time message), not `router.push`, to pick up cookies.
See [auth.md](.claude/auth.md) for details.

### CSRF (double-submit cookie)

Every state-changing request (POST/PUT/PATCH/DELETE) to the web server, signed in or not, must be same-origin and carry an `X-CSRF-Token` header equal to the `csrf_token` cookie, or it gets `403 CSRF_INVALID` (`csrfRejection` in `src/lib/server-auth-cookies.ts`). `src/proxy.ts` sets the cookie on every page (so the sign-in, registration, password-reset, invitation and second-factor forms have one before a session exists) and checks Server Actions; every route handler under `src/app/api` calls `csrfRejection` itself (`csrf-route-guard.test.ts` fails on one that does not). In the browser, `src/instrumentation-client.ts` wraps `fetch` (`src/lib/csrf-client.ts`) so every same-origin write, Next's Server Action requests and raw `fetch` included, carries the header. `navigator.sendBeacon` and `XMLHttpRequest` do not go through that wrapper: never use a beacon for a write, and set the header on an XHR yourself. The `/api/v1` proxy forwards the pair to the API, which checks it again.

### Markdown sanitisation

Rendered markdown (notes, finding descriptions, etc.) goes through `src/lib/sanitize-markdown.ts`. Every preview spreads `markdownPreviewSecurityProps` onto `MDEditor.Markdown` (and the editor's `previewOptions`): a `rehypeRewrite` pass plus a `rehypeSanitiseTree` plugin that runs after `rehype-attr`, because `rehype-attr` (enabled by @uiw/react-markdown-preview) adds attributes from `<!--rehype:...-->` comments after the rewrite hook. It neutralises `<script>/<iframe>/<object>/<embed>/<style>/<link>/<meta>/<base>/<form>`, svg/math and form controls, keeps only allowlisted attributes (no `style`, `on*`, `name`, `target`), keeps only the pipeline's own classes (`language-*`, `anchor`, ...), prefixes ids with `user-content-`, and rewrites non-http(s)/mailto/relative URLs to `#`. Do not disable it or render markdown without those props. If you need a new tag, attribute or class, extend the allowlist in that file and add a test in `sanitize-markdown.test.ts` / `src/components/ui/markdown-preview-xss.test.tsx`.

Scanner-supplied prose (finding descriptions, remediation and fix text from a scanner) goes through `ScannerText` (`features/shared/components/scanner-text.tsx`) instead: markdown with no raw HTML at all (HTML shows as text), links through `SafeExternalLink` (http/https only), no images, and scripts and commands detected by `src/lib/scanner-text.ts` rendered as `UntrustedTextBlock` code blocks (highlighting from `src/lib/code-tokens.ts`, Copy, Show more, "Example output"). Raw scanner output stays in `UntrustedTextBlock`. Its XSS tests are in `features/shared/components/__tests__/scanner-text.test.tsx`.

### Data-driven links, images and CSP (RFC-040)

Any `href`/`src` whose value comes from data (finding references, evidence URIs, asset or repository URLs, notification targets, avatars, tool logos) goes through `src/lib/safe-href.ts`: `<SafeExternalLink>` for external links, `safeHref()` for Next `<Link>`/`asChild` cases, `safeImageSrc()` for images. Never write a raw `href={finding.x}`. `src/lib/__tests__/raw-href-guard.test.ts` fails on one; only navigation config and constants may be added to its `REVIEWED` list. The CSP is set per request with a script nonce in `src/proxy.ts` (`src/lib/middleware/csp.ts`), with no `'unsafe-inline'` for scripts: do not add inline `<script>` without the nonce from the `x-nonce` request header. `proxy.ts` must stay in `src/` (next to `app/`), or Next.js does not load it.

## Sensors (formerly "agents") — RFC-023

The customer-side runtimes are **sensors**: route `/sensors` (Discovery → Sensors,
tabs by role), `src/features/sensors`, `src/lib/api/sensor-*`, API
`/api/v1/sensors`, permissions `sensors:*`, module `sensors`. Contract:
[`server/docs/rfcs/RFC-023-sensor-rename-contract.md`](../server/docs/rfcs/RFC-023-sensor-rename-contract.md).

- Never name a sensor concept "agent". `src/config/__tests__/sensor-vocabulary.test.ts`
  fails on the word outside `src/config/sensor-vocabulary-allowlist.json`
  (HTTP User-Agent, the AI-triage agent mode, the endpoint-agent role,
  historical audit rows, the `/agents` redirects).
- The UI never calls protocol v1 (`/api/v1/agent/*`); that is the sensors' wire.
- Old `/agents` URLs redirect (`src/config/legacy-sensor-routes.ts`).
- Audit rows written before the rename keep `agent.*`; label through
  `canonicalAuditAction` / `canonicalAuditResourceType` / `canonicalAuditMetadataKey`.
- A branch written before the rename catches up with `node scripts/rename/sensor-rename.mjs`.

## Settings navigation

Every settings page is listed once, in `src/config/settings-nav.ts` (groups You
Organization, AI, People, Security,
Findings and assets, Scanning, Tools and sensors, Integrations; a long group has
`section` sub-headings, e.g. Tools and sensors: Detection content, Freshness and
keys). The rail starts with "Back to app" and opens one group at a time: the
group of the current page, until the person opens another. There is no overview
page: `/settings` opens General, or the first page of the menu this person may
open (`settingsHome`). Place a page by the task it serves, and never put an
organization page in You or a personal page elsewhere. That
config drives the settings rail (the left sidebar swaps to it on `/settings/*`;
in the phone drawer "Settings" and "Back to app" switch the open drawer between
the two sets in place, `components/layout/sidebar-nav-view.tsx`; on a phone and
beside the tablet rail a "Settings menu" button above the page opens it) and the
Settings section of the command palette. Search in both
(`src/config/settings-search.ts`) also finds the settings inside a page: an
item's `anchors` name elements by id, and a result links to `<url>#<id>`, where
the page scrolls to and outlines it. A settings form saves through
`SettingsSaveBar` (`features/shared`): a sticky bar shown while there are
unsaved changes, Ctrl/⌘+S, and a prompt before leaving with unsaved changes. A settings page never adds a Save button of its own: `scripts/check-page-anatomy.sh` fails the pull request, and `e2e/specs/31-page-rhythm` fails a settings page that shows one at rest (its `SAVE_EXCEPTIONS` list only shrinks). The main sidebar's one "Settings" link is
pinned in its footer with Help (`sidebar-footer-links.tsx`, shared with the
admin console); Help's shortcut list is `src/config/keyboard-shortcuts.ts`,
and an entry needs a real handler (`keyboard-shortcuts.test.ts`).
Adding a settings page: add the item (with the permission and module the route
guard enforces, and en/vi strings); `settings-nav.test.ts` checks the rest.
Moved pages get a 308 in `src/config/legacy-routes.ts`.

## Access Control (RBAC)

```
User → Membership (owner | member) → Roles → Permissions (DO)
User → Groups + explicit asset access grants → Data Scope (SEE)
```

Being an asset owner is not a data-scope grant; the backend
is the only authority (`server/docs/architecture/authorization-matrix.md`, "Data scope").

```tsx
const { can } = usePermissions()             // from '@/lib/permissions'
<Can permission={Permission.AssetsWrite}><EditButton /></Can>
```

Permissions sync in real-time via `X-Permission-Stale` header. See [access-control.md](.claude/access-control.md).

---

## Next.js 16 Breaking Change

`middleware.ts` → `proxy.ts`, `export function middleware()` → `export function proxy()`. Node.js runtime (not Edge). Keep proxy lightweight — no DB calls or JWT verification.

---

## Commands

```bash
npm run dev          # Dev server (Turbopack)
npm run build        # Production build
npm run lint         # ESLint
npm run lint:fix     # ESLint auto-fix
npm run type-check   # TypeScript check
npm run validate     # type-check + lint
```

## Commits

`feat:` `fix:` `docs:` `style:` `refactor:` `perf:` `test:` `chore:` — No Co-Authored-By lines.

---

## Detailed Guides

- [architecture.md](.claude/architecture.md) — Structure deep dive
- [auth.md](.claude/auth.md) — Authentication & multi-tenant flow
- [access-control.md](.claude/access-control.md) — RBAC & permissions
- [account.md](.claude/account.md) — Account settings
- [style-guide.md](.claude/style-guide.md) — Coding style
- [patterns.md](.claude/patterns.md) — Code patterns & examples
- [i18n.md](.claude/i18n.md) — Internationalization
- [troubleshooting.md](.claude/troubleshooting.md) — Common issues

---

**Last Updated**: 2026-12-08

<!-- BEGIN:nextjs-agent-rules -->

# This is NOT the Next.js you know

This version has breaking changes — APIs, conventions, and file structure may all differ from your training data. Read the relevant guide in `node_modules/next/dist/docs/` (resolved from this file's directory; in monorepos the `next` package may not be visible from the repo root) before writing any code. Heed deprecation notices.

This block is written and re-added by `next dev` — verify at `node_modules/next/dist/server/lib/generate-agent-files.js`. Removing it from a diff only re-creates the uncommitted change; committing it with your work keeps the tree clean.

<!-- END:nextjs-agent-rules -->
