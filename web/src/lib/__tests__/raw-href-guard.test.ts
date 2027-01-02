/**
 * Guard: no data-driven `href` / `src` reaches the DOM without output encoding.
 *
 * Scanner references, evidence URIs, asset URLs and notification targets are
 * attacker-influenced (RFC-040 §5.4). A raw `href={finding.ref}` turns a
 * `data:` or `javascript:` value into a clickable link. This test parses
 * every .tsx file and checks each `href={…}` / `src={…}` JSX attribute. An
 * expression passes when it is provably safe:
 *
 *  - a string literal, or a template literal with a fixed same-origin path
 *    or a fixed `https://`/`http://`/`mailto:` prefix;
 *  - a call to an encoder (`safeHref`, `safeImageSrc`, `safeAvatarSrc`, `safeInternalHref`,
 *    `sanitizeExternalUrl`) or to an in-app route builder that returns a
 *    fixed-prefix path;
 *  - the attribute sits on `<SafeExternalLink>`, which encodes it itself;
 *  - a conditional / `??` / `||` whose branches all pass.
 *
 * Anything else must be listed in REVIEWED below with the reason it is not
 * data-driven (navigation config, a prop passthrough whose callers pass
 * route builders, a build-time constant). New entries need a reviewer to
 * agree; the usual fix is `<SafeExternalLink>` or `safeHref()` instead.
 */
import fs from 'node:fs'
import path from 'node:path'

import ts from 'typescript'
import { describe, expect, it } from 'vitest'

const SRC_ROOT = path.resolve(__dirname, '../..')

/** Functions whose return value is safe for href/src. */
const SAFE_CALLS = new Set([
  // Encoders (src/lib/safe-href.ts, src/lib/utils.ts)
  'safeHref',
  'safeImageSrc',
  'safeAvatarSrc',
  'safeInternalHref',
  'sanitizeExternalUrl',
  // Moves a docs catalog constant (src/lib/docs-links.ts) onto the brand's
  // documentation origin, which src/lib/brand.ts validated as https.
  'docsHref',
  // Route builders: each returns a fixed same-origin prefix, or a fixed
  // https://attack.mitre.org prefix, with the data only in the path/query.
  'assetDetailHref',
  // features/asset-groups/lib/group-link.ts: /assets/groups/ with the id
  // URI-encoded as one path segment.
  'assetGroupHref',
  // lib/context-link.ts: a fixed same-origin path; data only as
  // URLSearchParams values (hrefWith, newScanHref) or as a UUID-checked,
  // URI-encoded path segment of a known kind (contextHref).
  'hrefWith',
  'newScanHref',
  'contextHref',
  // features/organization/components/two-factor-impact.tsx: `/settings/members?` with two
  // fixed words and a boolean as URLSearchParams values.
  'peopleToDoHref',
  // app/(dashboard)/settings/roles/page.tsx: `/settings/roles?role=` with the id URI-encoded in the query.
  'roleHref',
  // app/(dashboard)/settings/sla-policies/page.tsx: `/settings/sla-policies?policy=` with the id URI-encoded in the query.
  'policyHref',
  // features/access-control/components/teams-section.tsx and assignment-rules-section.tsx:
  // `/settings/teams?team=` and `/settings/teams?tab=assignment-rules&rule=` with the id
  // URI-encoded in the query.
  'teamHref',
  'ruleHref',
  // features/assets/components/service-cells/issues-chip.tsx: `/findings?…`
  // with the asset id and fixed statuses in the query.
  'assetFindingsHref',
  // features/attack-surface/lib/attack-path-model.ts: `/attack-paths?` with
  // the asset id only as a URLSearchParams value.
  'attackPathHref',
  // features/assets/components/service-cells/open-findings-link.tsx: the same
  // fixed `/findings?` path, the component ids URLSearchParams-encoded.
  'technologyFindingsHref',
  'campaignHref',
  // features/components/lib/links.ts: `/components/` with the id URI-encoded
  // as one path segment.
  'componentHref',
  // features/vulnerabilities/lib/vuln-page.ts: `/findings?cve_id=…` with the
  // filters as URLSearchParams values.
  'cveFindingsHref',
  'findingsHrefForSources',
  // features/findings/lib/finding-link.ts: `/findings/` with the id URI-encoded
  // as one path segment.
  'findingDetailHref',
  // features/exploration/lib/leads.ts: `/exploration` with the asset and lead
  // ids only as URLSearchParams values.
  'explorationHref',
  'mitreTechniqueUrl',
  // features/findings/lib/quick-views.ts: `/findings?` with a quick view's
  // filter (from the API) only in the query.
  'quickViewHref',
  'registerHref',
  // features/scans/lib/scan-link.ts: `/scans/` with the id URI-encoded as one
  // path segment.
  'scanDetailHref',
  // features/findings/api/receipts-api.ts: `/findings?` with one fixed
  // "seen by" param name and the value as URLSearchParams.
  'seenByFindingsHref',
  // features/vulnerabilities/api/use-cve-exposure.ts: `/vulnerabilities/` with
  // the id URI-encoded.
  'vulnerabilityHref',
])

/** Components that encode their own href. */
const SAFE_TAGS = new Set(['SafeExternalLink'])

/**
 * Reviewed non-data hrefs, keyed `file|Tag|attr={expression}`. Each one is
 * navigation config, a build-time constant or a prop whose callers pass a
 * route builder or a constant.
 */
const REVIEWED = new Set([
  // The open findings card: both come from OPEN_FIGURE_LINKS, /findings with fixed filters.
  'features/dashboard/components/open-findings-card.tsx|Link|href={OPEN_FIGURE_LINKS.work}',
  'features/dashboard/components/open-findings-card.tsx|Link|href={line.href}',
  // Rendered only when the value starts with otpauth://totp/ (tested), an address that opens an
  // authenticator app and cannot run script; safeHref() allows web addresses only.
  'components/security/authenticator-setup.tsx|a|href={uri}',
  // AI work: lead.href is one of the page's own literals (/settings/ai) or /ai-work/ with the check id
  // encoded; groupHref() and seriousHref() are a fixed same-origin /ai-work prefix with the ids passed through encodeURIComponent.
  'features/ai-checks/components/check-page.tsx|Link|href={lead.href}',
  'features/ai-checks/components/results-page.tsx|Link|href={groupHref(checkId, group.key)}',
  'features/ai-checks/components/results-page.tsx|QueueCard|href={groupHref(id, g.key)}',
  'features/ai-checks/components/results-page.tsx|Link|href={seriousHref(id)}',
  'features/ai-checks/components/group-page.tsx|Link|href={seriousHref(id)}',
  // hrefOf() is /findings/ with the id encoded.
  'features/ai-checks/components/questions-table.tsx|Link|href={hrefOf(row.original)}',
  'features/ai-checks/components/questions-table.tsx|Link|href={hrefOf(q)}',
  'features/ai-checks/components/questions-table.tsx|QueueCard|href={hrefOf(q)}',
  // href is one of the two literals of PLACE; findingHref() is /findings/ with the id encoded.
  'features/ai-checks/components/no-false-positive.tsx|Link|href={href}',
  'features/ai-checks/components/unanswered-page.tsx|Link|href={findingHref(item)}',
  'features/ai-checks/components/unanswered-page.tsx|QueueCard|href={findingHref(f)}',
  // Step detail: href is linkHref() (features/exploration/lib/leads.ts), a fixed same-origin prefix
  // (/assets via assetDetailHref, /findings/, /scans/runs?run=) with the id URI-encoded.
  'features/exploration/components/lead-detail-sheet.tsx|Link|href={href}',
  // Campaigns list name: campaignDetailHref() is a fixed same-origin /pentest or /remediation campaigns path with the id; RowNameLink passes it through safeInternalHref.
  'features/campaigns/components/campaign-list.tsx|RowNameLink|href={campaignDetailHref(row.original.kind, row.original.id)}',
  // Account area navigation: ACCOUNT_NAV (config/account-nav.ts) holds literal same-origin paths;
  // the brand link picks between ACCOUNT_HOME_PATH (a literal in lib/middleware/config.ts) and a literal.
  'features/account/components/account-rail.tsx|Link|href={item.url}',
  "features/account/components/account-shell.tsx|Link|href={organizationName === undefined ? ACCOUNT_HOME_PATH : '/account'}",
  // Exception batch source link: batchSourceHref() is a fixed same-origin path (/vulnerabilities or
  // /remediation/tasks) with the id or CVE ids passed through encodeURIComponent; href and sourceHref hold its result.
  'features/findings/components/group-exceptions-panel.tsx|Link|href={href}',
  'features/findings/components/group-exceptions-panel.tsx|Link|href={sourceHref}',
  // Asset group page: findingsHref() is a fixed same-origin /findings prefix with the group id encoded and a severity from a fixed list.
  'app/(dashboard)/(discovery)/assets/groups/[id]/page.tsx|NextLink|href={findingsHref(severity)}',
  // Attack surface asset-type rows: typeHref() is a fixed same-origin /assets prefix with the type passed through encodeURIComponent.
  'app/(dashboard)/(scoping)/attack-surface/page.tsx|Link|href={typeHref(item.type)}',
  // StatsCard href only receives the callers' own constant routes (attack surface tiles).
  'features/shared/components/stats-card.tsx|Link|href={href}',
  // EDGE_FIX_HREFS is a build-time table of same-origin settings routes (features/scans/lib/edge-gap.ts).
  'features/scans/components/edge-gap-fixes.tsx|Link|href={EDGE_FIX_HREFS[fix]}',
  // SLA compliance links: /findings?<fixed filter keys> built by findingsHref from the SLA filter
  // constants and one SEVERITY_ORDER value (no API text reaches the href).
  "app/(dashboard)/(mobilization)/sla/page.tsx|Link|href={findingsHref(tileFilter('pastDue'), { severity: sev })}",
  "app/(dashboard)/(mobilization)/sla/page.tsx|Link|href={findingsHref(tileFilter('pastDue'))}",
  // Navigation config (src/config/*) and settings/category tables in code.
  // /settings lists the settings nav items and search results built from them
  // (src/config/settings-nav.ts urls, plus '#<anchor id>' from the same file).
  // integrationManageHref returns one of the constant settings paths only.
  'app/(dashboard)/settings/integrations/page.tsx|Link|href={integrationManageHref(i)}',
  'app/(dashboard)/settings/integrations/page.tsx|LinkCard|href={category.href}',
  'components/layout/grouped-nav.tsx|SidebarLink|href={item.url}',
  'components/layout/nav-group.tsx|SidebarLink|href={item.url}',
  'components/layout/nav-group.tsx|SidebarLink|href={url}',
  'components/layout/nav-pinned.tsx|SidebarLink|href={r.href}',
  'components/layout/top-nav.tsx|Link|href={href}',
  'components/layout/breadcrumb-nav.tsx|Link|href={item.path}',
  // readReturnPath(): only a same-app path ("/x", never "//x" or a URL).
  'components/layout/settings-sidebar-nav.tsx|SidebarViewSwitch|href={backHref}',
  // A path of settings-nav.ts (settingsHome), never data.
  'components/layout/sidebar-footer-links.tsx|SidebarViewSwitch|href={home}',
  // The prop of the shared Settings / Back to app row; its callers are listed here.
  'components/layout/sidebar-nav-view.tsx|SidebarLink|href={href}',
  'components/layout/sidebar-brand.tsx|Link|href={href}',
  'components/layout/module-gate.tsx|Link|href={backUrl}',
  // Create menu: openFormHref() of the constant CREATE_ACTION_DEFS paths.
  'components/layout/header-create-menu.tsx|Link|href={a.href}',
  'components/layout/org-card.tsx|Link|href={membersLink.url}',
  'components/layout/org-card.tsx|Link|href={apiKeysLink.url}',
  'features/shared/components/section-tabs.tsx|Link|href={tab.href}',
  // Asset detail sheet: callers pass assetDetailHref(id), a same-origin /assets/{id} route builder.
  'features/shared/components/detail-sheet-layout.tsx|Link|href={fullPageHref}',
  // Inventory overview: same-origin /assets?... paths built by buildOverview
  // (serializeInventoryFilters) and the fixed per-lens hint routes.
  'features/assets/components/overview/asset-categories-view.tsx|Link|href={href}',
  'features/assets/components/overview/asset-categories-view.tsx|Link|href={lens.href}',
  'features/assets/components/overview/asset-categories-view.tsx|Link|href={hint.href}',
  'features/assets/components/overview/asset-categories-view.tsx|Link|href={type.href}',
  'features/assets/components/overview/asset-categories-view.tsx|AttentionChip|href={lens.unownedHref}',
  'features/assets/components/overview/asset-categories-view.tsx|AttentionChip|href={lens.highRiskHref}',
  'features/assets/components/overview/asset-categories-view.tsx|AttentionChip|href={lens.reviewHref}',
  'features/scoping/components/scoping-overview.tsx|Link|href={r.href}',
  // Validation overview: route literals and findingsHref() over constant queries.
  'features/validation/components/validation-overview.tsx|Link|href={item.href}',
  'features/validation/components/validation-overview.tsx|Link|href={s.href}',
  // Build-time constants (process.env / literals in the module).
  'features/auth/components/legal-notice.tsx|a|href={termsUrl}',
  'features/auth/components/legal-notice.tsx|a|href={privacyUrl}',
  // Same-origin paths built in the component from route builders/literals.
  'features/assets/components/linked-assets-panel.tsx|Link|href={viewAllHref}',
  'features/auth/components/password-token-form.tsx|Link|href={copy.newLink.href}',
  // dataUri() wraps our own generated brand SVG constants (src/assets/brand-data.generated.ts) as a
  // base64 image/svg+xml data URI for the icon routes; no request data reaches it.
  'lib/brand-icons.tsx|img|src={dataUri(svg)}',
  'lib/brand-icons.tsx|img|src={dataUri(OG_IMAGE_SVG)}',
  // COVERAGE_SETTINGS_HREF is the string constant '/settings/scope' exported by managed-scan-banner.tsx.
  'features/scans/components/managed-scans-section.tsx|Link|href={COVERAGE_SETTINGS_HREF}',
  // Same constant internal route, shown in the runs tab's coverage summary.
  'features/scans/components/scan-runs-tab.tsx|Link|href={COVERAGE_SETTINGS_HREF}',
  // PLATFORM_CA_DOWNLOAD_PATH is the string constant '/api/v1/sensors/platform-ca' exported by platform-ca-panel.tsx.
  'features/mcp-oauth/components/trust-certificate.tsx|a|href={PLATFORM_CA_DOWNLOAD_PATH}',
  'features/mcp-oauth/components/other-machine.tsx|a|href={PLATFORM_CA_DOWNLOAD_PATH}',
  // Prop passthroughs: every caller passes a literal or route builder.
  'features/shared/components/link-card.tsx|Link|href={href}',
  'features/dashboard/components/activity-item.tsx|Link|href={href}',
])

function walk(dir: string, out: string[] = []): string[] {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '__tests__') continue
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) walk(full, out)
    else if (entry.name.endsWith('.tsx') && !/\.(test|spec)\.tsx$/.test(entry.name)) out.push(full)
  }
  return out
}

function isSafeTemplateHead(text: string): boolean {
  if (text.startsWith('/')) return !text.startsWith('//') && !text.startsWith('/\\')
  return /^(?:https?:\/\/[^/$]+\/|mailto:|#|\?)/i.test(text)
}

function calleeName(expr: ts.LeftHandSideExpression): string | undefined {
  if (ts.isIdentifier(expr)) return expr.text
  if (ts.isPropertyAccessExpression(expr)) return expr.name.text
  return undefined
}

/**
 * `const href = safeHref(x)` then `href={href}`: an identifier is safe when
 * its `const` declaration in the same file is. Filled per file by scan().
 */
let localConsts = new Map<string, ts.Expression>()

function collectConsts(sf: ts.SourceFile): Map<string, ts.Expression> {
  const consts = new Map<string, ts.Expression>()
  const visit = (node: ts.Node) => {
    if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.initializer &&
      ts.isVariableDeclarationList(node.parent) &&
      node.parent.flags & ts.NodeFlags.Const
    ) {
      // A name declared twice in one file is ambiguous: treat it as unsafe.
      if (consts.has(node.name.text))
        consts.set(node.name.text, ts.factory.createIdentifier('$ambiguous'))
      else consts.set(node.name.text, node.initializer)
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return consts
}

function isSafeExpression(expr: ts.Expression, depth = 0): boolean {
  if (depth > 5) return false
  if (ts.isIdentifier(expr) && localConsts.has(expr.text))
    return isSafeExpression(localConsts.get(expr.text)!, depth + 1)
  if (ts.isParenthesizedExpression(expr)) return isSafeExpression(expr.expression, depth)
  if (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr)) return true
  if (ts.isTemplateExpression(expr)) return isSafeTemplateHead(expr.head.text)
  if (ts.isIdentifier(expr) && expr.text === 'undefined') return true
  if (expr.kind === ts.SyntaxKind.NullKeyword) return true
  if (ts.isCallExpression(expr)) {
    const name = calleeName(expr.expression)
    return name !== undefined && SAFE_CALLS.has(name)
  }
  if (ts.isConditionalExpression(expr))
    return isSafeExpression(expr.whenTrue) && isSafeExpression(expr.whenFalse)
  if (
    ts.isBinaryExpression(expr) &&
    (expr.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken ||
      expr.operatorToken.kind === ts.SyntaxKind.BarBarToken)
  )
    return isSafeExpression(expr.left) && isSafeExpression(expr.right)
  if (ts.isNonNullExpression(expr)) return isSafeExpression(expr.expression)
  return false
}

interface Violation {
  key: string
  where: string
}

function scan(): Violation[] {
  const violations: Violation[] = []
  for (const file of walk(SRC_ROOT)) {
    const rel = path.relative(SRC_ROOT, file).split(path.sep).join('/')
    const text = fs.readFileSync(file, 'utf8')
    const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
    localConsts = collectConsts(sf)
    const visit = (node: ts.Node) => {
      if (
        ts.isJsxAttribute(node) &&
        ts.isIdentifier(node.name) &&
        (node.name.text === 'href' || node.name.text === 'src') &&
        node.initializer &&
        ts.isJsxExpression(node.initializer) &&
        node.initializer.expression
      ) {
        const element = node.parent.parent as ts.JsxOpeningLikeElement
        const tag = element.tagName.getText(sf)
        const expr = node.initializer.expression
        if (!SAFE_TAGS.has(tag) && !isSafeExpression(expr)) {
          const exprText = expr.getText(sf).replace(/\s+/g, ' ')
          const { line } = sf.getLineAndCharacterOfPosition(node.getStart(sf))
          violations.push({
            key: `${rel}|${tag}|${node.name.text}={${exprText}}`,
            where: `${rel}:${line + 1}`,
          })
        }
      }
      ts.forEachChild(node, visit)
    }
    visit(sf)
  }
  return violations
}

describe('raw href/src guard (RFC-040 output encoding)', () => {
  const violations = scan()

  it('every data-driven href/src goes through safeHref/safeImageSrc/<SafeExternalLink>', () => {
    const unreviewed = violations.filter((v) => !REVIEWED.has(v.key))
    expect(
      unreviewed.map((v) => `${v.where}  ${v.key}`),
      'Wrap the value in <SafeExternalLink>, safeHref() or safeImageSrc(). ' +
        'Only if it is provably not data-driven, add it to REVIEWED with a reason.'
    ).toEqual([])
  })

  it('has no stale REVIEWED entries', () => {
    const seen = new Set(violations.map((v) => v.key))
    expect([...REVIEWED].filter((k) => !seen.has(k))).toEqual([])
  })

  it('flags the shapes it is meant to catch', () => {
    const parse = (code: string) => {
      const sf = ts.createSourceFile('x.tsx', code, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
      let found: ts.Expression | undefined
      const visit = (n: ts.Node) => {
        if (ts.isJsxAttribute(n) && n.initializer && ts.isJsxExpression(n.initializer))
          found = n.initializer.expression
        ts.forEachChild(n, visit)
      }
      visit(sf)
      localConsts = collectConsts(sf)
      return found!
    }
    expect(isSafeExpression(parse('<a href={ref} />'))).toBe(false)
    expect(isSafeExpression(parse('<a href={finding.references[0]} />'))).toBe(false)
    expect(isSafeExpression(parse('<a href={`${base}/x`} />'))).toBe(false)
    expect(isSafeExpression(parse('<a href={`//${host}`} />'))).toBe(false)
    expect(isSafeExpression(parse('<a href={ok ? safeHref(u) : u} />'))).toBe(false)
    expect(isSafeExpression(parse('<a href={safeHref(u)} />'))).toBe(true)
    expect(isSafeExpression(parse('<a href={`/findings/${id}`} />'))).toBe(true)
    expect(isSafeExpression(parse('<a href={`https://nvd.nist.gov/vuln/${id}`} />'))).toBe(true)
    expect(isSafeExpression(parse('const h = safeHref(u); <a href={h} />'))).toBe(true)
    expect(isSafeExpression(parse('const h = u.url; <a href={h} />'))).toBe(false)
  })
})
