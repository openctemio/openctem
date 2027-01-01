/**
 * Guard: client data fetching goes through the shared API layer, one cache
 * key per URL, and every polling site is reviewed.
 *
 * research/81 (the page-load request budget) found that most redundant
 * requests came from three habits, each of which this test now counts:
 *
 *  1. RAW_FETCH: `fetch('/api/v1/...')` from a component or hook. It skips the
 *     shared client (`@/lib/api/client`: in-flight de-duplication, CSRF,
 *     token refresh, error mapping) and SWR's cache, so nothing else on the
 *     page can reuse the answer.
 *  2. TUPLE_KEY: an SWR key like `['/api/v1/x', tenantId]` or an opaque label
 *     like `['asset', id]`. SWR caches by key, so the same URL under
 *     `'/api/v1/x'` elsewhere is a second request and a second copy that
 *     `mutate('/api/v1/x')` never reaches. Key by the URL string: a tenant
 *     switch drops every cached answer (tenant-provider, clearSwrCache).
 *  3. POLLING: `refreshInterval`, or `useFollow`, which sets it. A page that
 *     polls what the WebSocket already pushes, or polls while hidden UI is
 *     closed, multiplies requests. New polling needs a reviewer to agree it
 *     cannot be an event.
 *
 * Each count is a ratchet. A file may not gain occurrences, and when a file
 * loses some, its entry below must be lowered (or removed) in the same change,
 * so the lists only ever shrink.
 */
import fs from 'node:fs'
import path from 'node:path'

import ts from 'typescript'
import { describe, expect, it } from 'vitest'

const SRC_ROOT = path.resolve(__dirname, '../..')
/** The platform console app's source (web/console/src), reported as console/... */
const CONSOLE_ROOT = path.resolve(SRC_ROOT, '../console/src')

/** Every scanned file with its reported path (tenant src, then the console). */
function scannedFiles(): Array<[string, string]> {
  const rel = (root: string, f: string, prefix = '') =>
    prefix + path.relative(root, f).split(path.sep).join('/')
  return [
    ...walk(SRC_ROOT).map((f): [string, string] => [f, rel(SRC_ROOT, f)]),
    ...walk(CONSOLE_ROOT).map((f): [string, string] => [f, rel(CONSOLE_ROOT, f, 'console/')]),
  ]
}

/** Where raw fetch is the implementation, not a bypass of it. */
const RAW_FETCH_EXEMPT_DIRS = ['lib/api/', 'app/api/', 'lib/admin-api/', 'console/app/api/']

/** Reviewed raw `fetch('/api/v1/…')` call sites, file → count. */
const RAW_FETCH_BASELINE: Record<string, number> = {
  'context/tenant-provider.tsx': 1,
  'features/pentest/components/attachment-upload.tsx': 1,
  'features/pentest/components/report-builder.tsx': 1,
  'features/scanner-templates/components/scanner-templates-section.tsx': 1,
  'features/tenant/components/create-team-form.tsx': 1,
  'stores/auth-store.ts': 1,
}

/** Reviewed `['/api/v1/…', …]` SWR keys, file → count. */
const TUPLE_KEY_BASELINE: Record<string, number> = {
  // Not one GET URL, so no URL key to share: every page of the inventory's
  // addresses merged into one result.
  'features/scan-zones/components/zone-coverage-card.tsx': 1,
  // A POST preview of the form being edited, keyed by its content.
  'features/scans/components/new-scan/workflow-preview.tsx': 1,
  // A POST preview of the typed quick scan, keyed by its content.
  'features/scans/components/quick-scan-preview.tsx': 1,
  // POST evaluations and the draft-policy preview, keyed by their bodies.
  'features/scan-windows/api/use-scan-windows.ts': 1,
  // The web's own build (not an API call) and the API's, per shell.
  'hooks/use-build-versions.ts': 2,
}

/** Reviewed `refreshInterval` options, file → count. */
const POLLING_BASELINE: Record<string, number> = {
  // Connected AI applications: own connections only, read only while the AI
  // work page has no work to show; a last use is written at most once a minute.
  'features/ai-checks/api/use-connected-ai.ts': 1,
  'app/(dashboard)/(discovery)/scans/[id]/page.tsx': 2,
  'app/(dashboard)/notifications/page.tsx': 1,
  'console/features/admin-console/api/use-admin-operations.ts': 1,
  'console/features/admin-console/api/use-admin-overview.ts': 1,
  'console/features/admin-console/api/use-admin-sessions.ts': 1,
  'console/features/admin-console/api/use-admin-system.ts': 1,
  // Shared fleet health and the queue depth are read-time values no event
  // pushes; the page is for an operator watching the fleet (30 s).
  'console/features/admin-console/api/use-shared-fleet.ts': 2,
  // Feed sync runs in the background and no event announces its end: the list
  // refreshes every 2 s only while a feed runs or right after a sync request,
  // otherwise once a minute.
  'console/features/admin-console/api/use-system.ts': 1,
  // An AI check runs in the background for hours and no event announces its
  // steps: one check is asked every 5 s only while it works, every 30 s while
  // it waits, never once it has ended; the list every 30 s.
  'features/ai-checks/api/use-ai-checks.ts': 2,
  // A person's own questions to the AI: places in the queue move without an
  // event, so the list is asked every 30 s only while one of them is open.
  'features/ai-checks/api/use-ai-questions.ts': 1,
  'features/ai-triage/hooks/use-ai-triage.ts': 1,
  // One finding's open AI run: the socket event is lost when the connection
  // drops, so an open run is also read every 30 s (docs/specs/ai-work-queue.md,
  // R23); sooner without the socket, never once the run has ended.
  'features/ai-triage/hooks/use-live-triage.ts': 1,
  // Scans, deadlines and rules write entries that no event announces: the
  // first page is read once a minute, only while the panel is open, the tab is
  // visible and no event made it read; a refused answer ends it.
  'features/findings/hooks/use-finding-activity-feed.ts': 1,
  // One finding inside a large AI work: the work sends no event for a finding it
  // has not asked yet, so it is read every 30 s while such a work is to ask
  // about the finding, and every minute otherwise.
  'features/ai-triage/api/use-ai-triage-api.ts': 1,
  // Data freshness is judged by a server check every 10 minutes that no event
  // announces: an open page asks again every 5 minutes, one shared request.
  'console/features/admin-console/components/feed-freshness-banner.tsx': 1,
  'features/threat-intel/hooks/use-feed-freshness.ts': 1,
  // Dashboard figures are precomputed snapshots on a refresh schedule no event
  // announces: one read when the next snapshot is due (at least 30 s apart),
  // every 15 s only while the first build runs.
  'features/dashboards/api/widget-data.ts': 1,
  // A scope change is applied in the background and no event announces its
  // end: asked every 3 s only while one is being applied (about a minute).
  'features/scope/components/scope-change-chip.tsx': 1,
  // The shared hook itself; the reads that use it are counted where they are.
  'lib/api/use-follow.ts': 1,
  'features/ci-runners/api/use-ci.ts': 1,
  // Runs and refused exchanges are polled only while the CI setup dialog
  // waits for a first run (10 s, the dialog open): neither is pushed as an
  // event.
  'features/ci-runners/components/ci-setup-wizard.tsx': 2,
  // The receipts of a running scan, polled only while it runs (no event announces
  // each report); 0 when the run is over.
  'features/findings/api/receipts-api.ts': 1,
  // A source retirement archives findings in batches and no event announces each
  // batch: the list (2 s) and one retirement (1.5 s) are polled only while one is
  // applying or restoring; 0 once it is done.
  'features/findings/api/source-retirement-api.ts': 2,
  'features/findings/api/use-finding-retests.ts': 1,
  'features/findings/api/use-findings-api.ts': 1,
  'features/notifications/api/use-notification-api.ts': 1,
  // Whether each policy is open is computed at read time.
  'features/proxy-pools/api/use-proxy-pool-test.ts': 1,
  'features/scan-windows/api/use-scan-windows.ts': 1,
  'features/scans/components/run-detail-sheet.tsx': 1,
  // The log of a task that is still running or waiting, re-read every 3 s only while
  // the dialog is open on a live task (no event streams log lines); 0 once it settles.
  'features/scans/components/run-task-logs-dialog.tsx': 1,
  // The support-access banner (RFC-063): a console session opening or a grant
  // running out is not pushed as an event; one small read a minute tells
  // every member while platform support can read the organization's data.
  'features/support-access/api/use-support-access.ts': 1,
  // The run list and its counts poll on their own clocks: fast only while a
  // listed run is live (research/81); it was one shared 30 s poll before.
  'features/scans/components/scan-runs-tab.tsx': 2,
  // The approve page polls the new sensor until its first heartbeat, then stops.
  'features/sensors/components/activate-sensor.tsx': 1,
  'features/sensors/components/sensor-detail-sheet.tsx': 1,
  'features/sensors/components/sensor-install-flow.tsx': 1,
  // Add sensor: the approved sensor's first heartbeat, stops once it is seen.
  'features/sensors/components/sensor-install-result.tsx': 1,
  'lib/api/hooks.ts': 1,
  'lib/api/scan-workflow-hooks.ts': 1,
  'lib/api/security-hooks.ts': 1,
  'lib/api/sensor-hooks.ts': 6,
  'lib/api/sensor-pairing-hooks.ts': 1,
  // A sensor's readiness checklist is computed at read time from its grant,
  // zones, scope and last reports; re-read every 10 s only while something
  // is not ready and the checklist is on screen, 0 once it is ready.
  'lib/api/sensor-readiness-hooks.ts': 1,
  // Sensors waiting for approval: an enrollment token's sensor arrives with
  // no event to the page; polled only while the Enrollment tokens tab is open.
  'lib/api/sensor-enrollment-hooks.ts': 1,
}

function walk(dir: string, out: string[] = []): string[] {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) {
      if (entry.name === 'node_modules' || entry.name === '__tests__' || entry.name === 'generated')
        continue
      walk(full, out)
    } else if (/\.(ts|tsx)$/.test(entry.name) && !/\.(test|spec)\.(ts|tsx)$/.test(entry.name)) {
      out.push(full)
    }
  }
  return out
}

/** The literal text a string or template literal starts with, if any. */
function literalPrefix(node: ts.Node | undefined): string | null {
  if (!node) return null
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return node.text
  if (ts.isTemplateExpression(node)) return node.head.text
  return null
}

const SWR_HOOKS = new Set(['useSWR', 'useSWRImmutable', 'useSWRInfinite'])

/** A tuple element that partitions a key by tenant. */
const TENANT_IDENT = /^(tid|tenantId|currentTenantId|tenantID)$/

/** `x as T`, `x!` and `(x)` → `x`. */
function unwrap(node: ts.Expression): ts.Expression {
  while (
    ts.isAsExpression(node) ||
    ts.isNonNullExpression(node) ||
    ts.isParenthesizedExpression(node)
  )
    node = node.expression
  return node
}

function isSwrCall(node: ts.CallExpression): boolean {
  return ts.isIdentifier(node.expression) && SWR_HOOKS.has(node.expression.text)
}

interface Counts {
  rawFetch: Record<string, number>
  tupleKey: Record<string, number>
  polling: Record<string, number>
}

function scan(): Counts {
  const counts: Counts = { rawFetch: {}, tupleKey: {}, polling: {} }
  const bump = (m: Record<string, number>, f: string) => (m[f] = (m[f] ?? 0) + 1)

  for (const [file, rel] of scannedFiles()) {
    const text = fs.readFileSync(file, 'utf8')
    if (!/fetch\(|useSWR|refreshInterval|useFollow/.test(text)) continue
    const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true)
    const rawFetchExempt = RAW_FETCH_EXEMPT_DIRS.some((d) => rel.startsWith(d))
    const usesSwr = text.includes('useSWR')

    const visit = (node: ts.Node) => {
      if (ts.isCallExpression(node) && ts.isIdentifier(node.expression)) {
        const name = node.expression.text
        if (name === 'fetch' && !rawFetchExempt) {
          const prefix = literalPrefix(node.arguments[0])
          if (prefix !== null && prefix.startsWith('/api/')) bump(counts.rawFetch, rel)
        }
        if (SWR_HOOKS.has(name)) {
          let key = node.arguments[0]
          // `cond ? key : null` — look at the key branch.
          if (key && ts.isConditionalExpression(key)) key = key.whenTrue
          if (key && ts.isArrayLiteralExpression(key)) key = unwrap(key)
          if (key && ts.isArrayLiteralExpression(key)) {
            const first = key.elements[0]
            const isUrlConst =
              first !== undefined && ts.isIdentifier(first) && /_URL$|Url$/.test(first.text)
            // Any string as the first element: a URL (`['/api/v1/x', tid]`)
            // or an opaque label (`['asset', id]`), never shared with the
            // URL-keyed readers of the same endpoint.
            if (literalPrefix(first) !== null || isUrlConst) bump(counts.tupleKey, rel)
          }
        }
      }
      // A key builder that returns `[url, tenantId]` (the same tuple, one level
      // removed from the useSWR call).
      if (
        usesSwr &&
        ts.isArrayLiteralExpression(node) &&
        node.elements.length >= 2 &&
        !(node.parent && ts.isCallExpression(node.parent) && isSwrCall(node.parent)) &&
        node.elements.slice(1).some((e) => {
          const u = unwrap(e)
          if (ts.isIdentifier(u)) return TENANT_IDENT.test(u.text)
          // currentTenant.id / currentTenant?.id
          return (
            ts.isPropertyAccessExpression(u) &&
            u.name.text === 'id' &&
            /tenant/i.test(u.expression.getText())
          )
        }) &&
        (ts.isIdentifier(unwrap(node.elements[0])) ||
          (literalPrefix(node.elements[0]) ?? '').startsWith('/api/'))
      ) {
        bump(counts.tupleKey, rel)
      }
      if (
        ts.isPropertyAssignment(node) &&
        ts.isIdentifier(node.name) &&
        node.name.text === 'refreshInterval' &&
        !(ts.isNumericLiteral(node.initializer) && node.initializer.text === '0')
      ) {
        bump(counts.polling, rel)
      }
      // useFollow polls for its caller, who is the one to review.
      if (
        ts.isCallExpression(node) &&
        ts.isIdentifier(node.expression) &&
        node.expression.text === 'useFollow'
      ) {
        bump(counts.polling, rel)
      }
      ts.forEachChild(node, visit)
    }
    visit(sf)
  }
  return counts
}

function ratchet(name: string, found: Record<string, number>, baseline: Record<string, number>) {
  const problems: string[] = []
  for (const [file, n] of Object.entries(found)) {
    const allowed = baseline[file] ?? 0
    if (n > allowed) problems.push(`${name}: ${file} has ${n} (reviewed: ${allowed})`)
  }
  for (const [file, allowed] of Object.entries(baseline)) {
    const n = found[file] ?? 0
    if (n < allowed)
      problems.push(`${name}: ${file} now has ${n}; lower its baseline entry from ${allowed}`)
  }
  return problems
}

describe('request hygiene guard', () => {
  const counts = scan()

  it('no new raw fetch of /api/ outside the API layer', () => {
    expect(ratchet('RAW_FETCH', counts.rawFetch, RAW_FETCH_BASELINE)).toEqual([])
  })

  it('no new [url, …] tuple SWR keys (key by the URL string)', () => {
    expect(ratchet('TUPLE_KEY', counts.tupleKey, TUPLE_KEY_BASELINE)).toEqual([])
  })

  it('no unreviewed polling (refreshInterval)', () => {
    expect(ratchet('POLLING', counts.polling, POLLING_BASELINE)).toEqual([])
  })

  // Links come from @/components/link, which prefetches on intent: a
  // next/link Link prefetches as soon as it is in view (two route requests
  // each).
  it('links prefetch on intent (no Link from next/link outside @/components/link)', () => {
    const allowed = new Set([
      'components/link.tsx',
      // The rail's own intent link, and useLinkStatus.
      'components/layout/sidebar-link.tsx',
    ])
    const offenders: string[] = []
    for (const [file, rel] of scannedFiles()) {
      if (allowed.has(rel)) continue
      const text = fs.readFileSync(file, 'utf8')
      if (/^import\s+Link\b[^;]*from\s+['"]next\/link['"]/m.test(text)) offenders.push(rel)
    }
    expect(offenders).toEqual([])
  })
})
