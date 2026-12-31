import fs from 'fs'
import path from 'path'
import { test as storedSessionTest, type Page, type TestInfo } from '@playwright/test'
import { test, expect } from '../fixtures/authenticated-page'
import {
  BREAK_KINDS,
  findBreaks,
  formatBreaks,
  richData,
  type Breaks,
  type Scenario,
} from '../helpers/text-breaks'
import {
  CONTROL_DEAD_ROOM_WIDTH,
  findEmptyTail,
  findMenuDeadRoom,
  findMatrixBreaks,
  isSignedOutRoute,
  matrixWidths,
  MATRIX_KINDS,
  FRAME_FULL_BLEED,
  openedPath,
  probeMenuDeadRoom,
  DETAIL_OVERLAY_WIDTHS,
  OVERLAY_WIDTHS,
  resolveRoute,
  ROUTE_STATES,
  routeSlug,
  SIDEBAR_WIDTHS,
  signInAs,
  statePath,
  type MatrixBreaks,
} from './layout-matrix'
import { formatMixedRow, probeRowMix } from './page-anatomy'
import { isFindingsList } from './findings-list'

/**
 * No text overlaps, no word broken inside, nothing cut without an ellipsis,
 * one control height per row, no English left in vi, no label without a
 * value and no row bunched at one side (a phone card with nothing at its end,
 * a title row line with an empty start), on every list and its main overlays,
 * with data that is hard on the layout (helpers/text-breaks.ts).
 *
 * Regression guarded (owner report 2026-11-19, /assets at 390 px, dark): a
 * system description ("IP address auto-created from DNS resolution") sat in
 * the card's type line; the line was told not to wrap, so the type label was
 * squeezed to "IP Addres / s" and the description ran under the Risk score.
 * The seed had no description, so every spec passed.
 *
 * Variants per route: 390x844 en and vi (light), 1440x900, 1280x800 and 1024x768 en; 0 and 1 rows at
 * 390 en; at 390 en the row menu, the filters sheet, the detail sheet and the
 * page's main dialog when the page has them; the detail sheet also at 1440 en.
 * In the detail sheet every tab is opened and its folded sections expanded
 * (walkLayer).
 *
 * The checks are shared here; the specs 75a-75d (specs/75a-layout-breaks-lists.spec.ts and
 * its siblings) each register one family of routes so the planner can put them on
 * different shards.
 *
 * The full sweep (every route, dark theme, screenshots) runs the lists spec only:
 *   LAYOUT_SWEEP_ROUTES=<routes.json> LAYOUT_SWEEP_OUT=<dir> LAYOUT_SWEEP_FULL=1
 * routes.json: [{ "path": "/assets" }, ...]; findings land in <dir>/<slug>.json.
 */

type Variant = {
  tag: string
  width: number
  height: number
  lang: 'en' | 'vi'
  theme: 'light' | 'dark'
  scen: Scenario
  overlay?: Overlay
  /** The app sidebar's state (cookie `sidebar_state`); the default is open. */
  sidebar?: 'open' | 'closed'
}
type Overlay = 'rowmenu' | 'filters' | 'detail' | 'dialog'
/** A matrix dialog variant: which of the page's dialog triggers it opens. */
type DialogPick = { nth?: number }

const PHONE = { width: 390, height: 844 }
const DESKTOP = { width: 1440, height: 900 }
const TABLET = { width: 1024, height: 768 }
const LAPTOP = { width: 1280, height: 800 }
const SMALL_TABLET = { width: 768, height: 1024 }

/**
 * Settings answers richData leaves alone (it skips /settings): the pages that
 * list records read from them get hard rows here, per scenario.
 */
function scanGovernance(scen: Scenario) {
  const rules = [
    {
      name: 'Crown jewels outside business hours on the production payment network and the gateways',
      conditions: {
        crown_jewel: true,
        hours: {
          match: 'outside',
          windows: [{ days: ['mon', 'tue', 'wed', 'thu', 'fri'], start: '09:00', end: '18:00' }],
        },
      },
      requirement: {
        approvals: 2,
        approver_roles: ['owner', 'admin'],
        require_justification: true,
      },
    },
    {
      name: 'Quét dải mạng rộng của chi nhánh Hà Nội và Thành phố Hồ Chí Minh ngoài giờ làm việc',
      monitor: true,
      conditions: { cidr_wider_than: 20, targets_over: 500, asset_tags: ['pci', 'prod'] },
      requirement: { approvals: 1, require_ticket: true, ticket_pattern: '^SEC-[0-9]+$' },
    },
    { name: 'x', enabled: false, conditions: {}, requirement: { approvals: 1 } },
  ].map((r, i) => ({ id: `00000000-0000-4000-8000-00000000000${i}`, enabled: true, ...r }))
  const n = scen === 'empty' ? 0 : scen === 'one' ? 1 : rules.length
  return {
    mode: 'on',
    source: 'organization',
    organization_mode: 'on',
    platform_policy: 'tenant_controlled',
    selectable_modes: ['off', 'on', 'strict'],
    scope_entries_need_approval: false,
    rules: rules.slice(0, n),
    pending_expiry_days: 7,
    presets: { light: [], standard: [], strict: [] },
  }
}
/** Presets of the risk scoring page: the known names and one long custom name that must wrap. */
function riskPresets(scen: Scenario) {
  const names = [
    'default',
    'banking',
    'healthcare',
    'ecommerce',
    'government',
    'legacy',
    'regional-payment-processors-and-card-schemes-extended-review',
  ]
  const n = scen === 'empty' ? 0 : scen === 'one' ? 1 : names.length
  return names.slice(0, n).map((name) => ({ name, config: {} }))
}
/** A weighted model with every control on screen: the seed's default model hides most of them. */
/** What a new priority model changed: more assets than the page lists, one with a very long name. */
export function modelChange() {
  return {
    change: {
      id: 1,
      at: '2026-12-26T10:00:00Z',
      finished: false,
      limited: false,
      findings_checked: 2400,
      findings_raised: 1248,
      raised_to_p0: 200,
      findings_lowered: 12,
      deadlines_tightened: 640,
      assets: Array.from({ length: 5 }, (_, i) => ({
        id: `00000000-0000-4000-8000-${String(i).padStart(12, '0')}`,
        name:
          i === 1
            ? 'payments-gateway-settlement-reconciliation.internal.ap-southeast-1.example.com'
            : `host-${i}.example.com`,
        priority_class: i < 3 ? 'P0' : 'P1',
        open_findings: i === 1 ? 1234 : 9,
        exposure: i === 2 ? 'unknown' : 'private',
      })),
      assets_total: 200,
    },
  }
}

function riskSettings() {
  return {
    preset: 'custom',
    score_composition_mode: 'multiply',
    floor_unowned_at_p2: true,
    weights: { exposure: 30, criticality: 25, findings: 30, ctem: 15 },
    exposure_scores: { public: 100, restricted: 70, private: 40, isolated: 10, unknown: 50 },
    exposure_multipliers: { public: 1.5, restricted: 1.2, private: 1, isolated: 0.5, unknown: 1 },
    criticality_scores: { critical: 100, high: 75, medium: 50, low: 25, none: 0 },
    finding_impact: {
      mode: 'severity_weighted',
      per_finding_points: 5,
      finding_cap: 20,
      severity_weights: { critical: 10, high: 7, medium: 4, low: 2, info: 0 },
    },
    ctem_points: {
      enabled: true,
      internet_accessible: 15,
      pii_exposed: 10,
      phi_exposed: 15,
      high_risk_compliance: 10,
      restricted_data: 10,
    },
    risk_levels: { critical_min: 80, high_min: 60, medium_min: 40, low_min: 20 },
  }
}
/**
 * Tool source keys: long source names and tool lists, a set key that was never
 * used, one rotated by a person with a long name, and a source with no key.
 */
function toolSources(scen: Scenario) {
  const sources = [
    {
      id: 'alienvault',
      name: 'AlienVault OTX',
      tools: ['subfinder', 'amass', 'httpx', 'nuclei', 'katana'],
      format: 'key',
      key: {
        set: true,
        last4: 'ab12',
        enabled: true,
        updated_at: '2026-11-10T08:00:00Z',
        updated_by_name: 'Nguyễn Thị Minh Khuê Hoàng Phương Thảo',
        last_used_at: '2026-11-19T21:30:00Z',
      },
    },
    {
      id: 'securitytrails-enterprise-passive-dns',
      name: 'SecurityTrails passive DNS and historical records',
      tools: ['subfinder'],
      format: 'key',
      key: { set: true, last4: '9f0e', enabled: false, updated_at: '2026-10-01T08:00:00Z' },
    },
    {
      id: 'censys',
      name: 'Censys',
      tools: ['subfinder', 'amass'],
      format: 'pair',
      format_hint: 'TOKEN:ORG_ID',
      key: null,
    },
    { id: 'bevigil', name: 'BeVigil', tools: ['subfinder'], format: 'key', key: null },
  ]
  return { sources: sources.slice(0, scen === 'empty' ? 0 : scen === 'one' ? 1 : sources.length) }
}
/** Exception rules with long names, every state and type (the API returns the whole list). */
function suppressions(scen: Scenario) {
  const day = 24 * 60 * 60 * 1000
  const base = {
    tenant_id: 't',
    requested_by: '00000000-0000-4000-8000-000000000001',
    requested_at: new Date(Date.now() - 3 * day).toISOString(),
    created_at: '2026-10-01T08:00:00Z',
    updated_at: '2026-10-01T08:00:00Z',
  }
  const rules = [
    {
      id: 'sup-1',
      name: 'Payments legacy TLS until the migration of the card gateway is finished',
      suppression_type: 'accepted_risk',
      rule_id: 'tls-weak-cipher-suites-accepted-on-legacy-gateways',
      tool_name: 'nuclei',
      status: 'pending',
      expires_at: new Date(Date.now() + 40 * day).toISOString(),
    },
    {
      id: 'sup-2',
      name: 'Test fixtures in example/payments',
      suppression_type: 'false_positive',
      rule_id: 'generic-api-key',
      path_pattern: 'test/fixtures/**',
      status: 'approved',
      approved_by: '00000000-0000-4000-8000-000000000002',
      expires_at: new Date(Date.now() + 5 * day).toISOString(),
    },
    {
      id: 'sup-3',
      name: 'Kiosk Windows 7 build',
      suppression_type: 'wont_fix',
      tool_name: 'network-scanner',
      status: 'expired',
      expires_at: '2026-11-01T00:00:00Z',
    },
    {
      id: 'sup-4',
      name: 'Old marketing site on www.example.com',
      suppression_type: 'false_positive',
      path_pattern: 'legacy/**',
      status: 'rejected',
      rejected_by: '00000000-0000-4000-8000-000000000002',
      rejection_reason: 'Not funded',
    },
  ].map((r) => ({ ...base, ...r }))
  const data = rules.slice(0, scen === 'empty' ? 0 : scen === 'one' ? 1 : rules.length)
  return { data, total: data.length }
}

/**
 * Import and run receipts, the mix a real organization has: runs that changed
 * findings (big counts, a long tool name), runs that only re-detected, runs of
 * asset-discovery tools that received no findings (several in a row, the
 * repeated rows the list folds), a partial run (some findings not stored), and
 * failed, processing and queued ones.
 */
function receipts(scen: Scenario) {
  const zero = {
    created: 0,
    updated: 0,
    reactivated: 0,
    closed: 0,
    skipped: 0,
    failed: 0,
    suppressed: 0,
  }
  const changed = (k: number) => ({
    ...zero,
    created: 12 * k,
    updated: 1280 * k,
    reactivated: 3,
    closed: 40 * k,
    suppressed: 4,
  })
  const kinds = ['upload', 'scan_run', 'command', 'ci_run', 'connector', 'sensor', 'platform']
  const all = Array.from({ length: 25 }, (_, i) => {
    const row = {
      id: `rcpt-${i}`,
      status: 'completed',
      source: { kind: kinds[i % kinds.length], ref: `run-${i}` },
      tool: ['nuclei', 'network vulnerability scanner export', 'trivy'][i % 3],
      received: 18402 - i,
      counts: changed(i + 1),
      assets: { created: 0, updated: 0, recorded_on_name: 0 },
      errors: [] as { index: number; code: string }[],
      started_at: new Date(Date.now() - (i + 1) * 3600_000).toISOString(),
    }
    // Asset discovery (subfinder, dnsx): no findings at all, only assets.
    if ([1, 2, 3, 5, 6, 9, 10, 13, 16, 17, 20, 21, 23].includes(i)) {
      return {
        ...row,
        source: { kind: 'scan_run', ref: `run-${i}` },
        tool: i % 4 === 0 ? 'dnsx' : 'subfinder',
        received: 0,
        counts: zero,
        assets: { created: i % 3, updated: 14 + i, recorded_on_name: 0 },
      }
    }
    // Re-detected only: received findings, nothing changed.
    if (i === 7 || i === 12)
      return { ...row, tool: 'httpx', counts: { ...zero, updated: 18402 - i } }
    if (i === 8)
      return {
        ...row,
        status: 'failed',
        counts: zero,
        received: 0,
        errors: [{ index: 0, code: 'parse_error' }],
      }
    if (i === 11)
      return {
        ...row,
        counts: { ...changed(2), skipped: 9, failed: 57 },
        errors: [{ index: 3, code: 'invalid_finding' }],
      }
    if (i === 14) return { ...row, status: 'processing', counts: { ...zero, created: 4 } }
    if (i === 18) return { ...row, status: 'queued', received: 0, counts: zero }
    if (i % 5 === 4) return { ...row, tool: '' }
    return row
  })
  const data = all.slice(0, scen === 'empty' ? 0 : scen === 'one' ? 1 : all.length)
  const total = scen === 'rich' ? 380 : data.length
  return {
    data,
    total,
    page: 1,
    per_page: 50,
    total_pages: Math.max(1, Math.ceil(total / 50)),
    totals: {
      receipts: total,
      received: 18402,
      created: 611,
      updated: 15002,
      reactivated: 12,
      closed: 388,
      skipped: 300,
      failed: 57,
      suppressed: 40,
    },
  }
}

/** Certificates with long subjects, a wildcard, a self-signed one and every status. */
function certificates(scen: Scenario) {
  const day = 86_400_000
  const rows = Array.from({ length: 25 }, (_, i) => {
    const status = (['expired', 'expiring_soon', 'ok', 'ok', 'unknown'] as const)[i % 5]
    const days = status === 'expired' ? -(i + 3) : status === 'expiring_soon' ? i + 2 : 90 + i
    return {
      asset_id: `00000000-0000-4000-8000-0000000c${String(i).padStart(4, '0')}`,
      name: `cert-${i}`,
      subject_cn:
        i % 4 === 0
          ? `payments-gateway-eu-west-production-cluster-${i}.internal.example.com`
          : i % 4 === 1
            ? '*.example.com'
            : `www${i}.example.com`,
      issuer_cn:
        i % 3 === 0 ? 'Example Trust Services Issuing CA 2 (Extended Validation)' : 'Example CA R3',
      issuer_org: i % 3 === 0 ? 'Example Trust Services Limited' : 'Example Certificate Authority',
      fingerprint_sha256: `${'ab12cd34'.repeat(8).slice(0, 63)}${i % 10}`,
      not_before: new Date(Date.now() - (300 - days) * day).toISOString(),
      not_after: new Date(Date.now() + days * day).toISOString(),
      status,
      days_to_expiry: days,
      is_self_signed: i % 7 === 3,
      is_wildcard: i % 4 === 1,
      first_seen: new Date(Date.now() - (i + 1) * 5 * 3600_000).toISOString(),
      last_seen: new Date(Date.now() - i * 3600_000).toISOString(),
    }
  })
  const data = rows.slice(0, scen === 'empty' ? 0 : scen === 'one' ? 1 : rows.length)
  return { data, total: scen === 'rich' ? 312 : data.length, page: 1, per_page: 20 }
}
function certificateStats(scen: Scenario) {
  if (scen === 'empty') return { total: 0, expired: 0, expiring_soon: 0, ok: 0, unknown: 0 }
  return { total: 312, expired: 41, expiring_soon: 18, ok: 240, unknown: 13 }
}

/** Attack surface changes of every kind, with long asset names and values. */
function easmChanges(scen: Scenario) {
  const kinds = [
    'dns_dangling',
    'exposure_new',
    'port_opened',
    'host_added',
    'domain_expiring',
    'cert_expiring',
    'cert_changed',
    'dns_changed',
    'tech_changed',
    'port_closed',
    'host_removed',
    'future_kind',
  ]
  const items = Array.from({ length: 24 }, (_, i) => ({
    id: `chg-${i}`,
    kind: kinds[i % kinds.length],
    asset_id: i % 6 === 5 ? '' : `00000000-0000-4000-8000-0000000d${String(i).padStart(4, '0')}`,
    asset_name:
      i % 6 === 5
        ? ''
        : i % 3 === 0
          ? `customer-portal-staging-eu-central-edge-${i}.internal.example.com`
          : `host${i}.example.com`,
    severity: i % 4 === 1 ? 'high' : undefined,
    exposure_id: i % 4 === 1 ? `exp-${i}` : undefined,
    new: i % 4 === 1 ? 'Exposed administration interface without authentication' : undefined,
    added: i % 5 === 2 ? ['443/tcp', '8443/tcp', '9200/tcp'] : [],
    removed: i % 5 === 3 ? ['80/tcp'] : [],
    at: new Date(Date.now() - (i + 1) * 2 * 3600_000).toISOString(),
  }))
  const data = items.slice(0, scen === 'empty' ? 0 : scen === 'one' ? 1 : items.length)
  return {
    items: data,
    total: data.length,
    counts: Object.fromEntries(
      kinds.slice(0, 10).map((k, i) => [k, scen === 'empty' ? 0 : 3 + i * 11])
    ),
    next_cursor: scen === 'rich' ? 'cursor-2' : undefined,
  }
}

/**
 * The fix plan with many tasks (/remediation): long titles, every state, late
 * and missing deadlines, owners and none, a first page of 25 out of 34.
 */
function fixPlanTasks(scen: Scenario) {
  const states = ['open', 'in_progress', 'verifying', 'open', 'in_progress'] as const
  const titles = [
    'Update WordPress to 7.1.1 or the corresponding security release for the installed maintenance branch.',
    'Remove the secret from the codebase and rotate or revoke it immediately.',
    'Upgrade golang.org/x/crypto from v0.35.0 to 0.52.0',
    'Upgrade log4j-core to 2.15.0',
  ]
  const tasks = Array.from({ length: 25 }, (_, i) => {
    const total = 31 - i
    const verified = Math.floor(total / (2 + (i % 4)))
    return {
      id: `00000000-0000-4000-8000-0000000f${String(i).padStart(4, '0')}`,
      action_id: `act-${i}`,
      action_key: `upgrade:go:pkg${i}:1.0.${i}`,
      action_kind: 'upgrade',
      action_title: titles[i % titles.length],
      title: i % 3 === 0 ? `${titles[i % titles.length]} (${i + 1})` : titles[i % titles.length],
      description: '',
      assignee_user_id: i % 3 === 2 ? undefined : '00000000-0000-4000-8000-00000000a001',
      assignee_group_id: i % 4 === 1 ? '00000000-0000-4000-8000-00000000b001' : undefined,
      state: states[i % states.length],
      deadline:
        i % 5 === 4
          ? undefined
          : new Date(Date.now() + (i % 3 === 0 ? -1 : 1) * (i + 2) * 86400_000).toISOString(),
      deadline_source: 'member',
      counts: {
        total,
        open: total - verified,
        in_progress: 0,
        fix_applied: i % 2,
        closed: verified,
        verified,
        related: 0,
        risk_points: 64 - i * 2,
      },
      hidden_members: 0,
      version: 1,
      created_at: new Date(Date.now() - 30 * 86400_000).toISOString(),
      updated_at: new Date(Date.now() - i * 3600_000).toISOString(),
    }
  })
  const data = tasks.slice(0, scen === 'empty' ? 0 : scen === 'one' ? 1 : tasks.length)
  const total = scen === 'rich' ? 34 : data.length
  return { data, total, page: 1, per_page: 25 }
}

/** Campaigns of both kinds with every column hard on the layout: a long name and lead, a late window, a hidden progress. */
function campaignListPage(scen: Scenario) {
  const day = 86_400_000
  const at = (d: number) => new Date(Date.now() + d * day).toISOString()
  const mk = (
    i: number,
    kind: 'test' | 'fix',
    type: string,
    stage: string,
    over: Record<string, unknown> = {}
  ) => ({
    kind,
    id: `00000000-0000-4000-8000-00000000c0${i}`,
    type,
    name: [
      'Payments web app, Q1 pentest',
      'Fix Critical CVEs Q2 for the payment gateways and the regional card schemes',
      'Network Segmentation',
      'Cloud accounts, quarterly review',
    ][i % 4],
    status: kind === 'test' ? 'in_progress' : 'active',
    stage,
    start_date: at(-20),
    end_date: at(i === 1 ? -208 : 12),
    lead_id: '00000000-0000-4000-8000-00000000a001',
    lead_name: i === 1 ? 'Nguyễn Thị Phương Thảo, Network and Platform Engineering' : 'Minh',
    progress: i === 3 ? undefined : 10 + i * 20,
    open_items: kind === 'fix' ? 1204 : undefined,
    created_at: '2026-10-01T00:00:00Z',
    updated_at: '2026-10-01T00:00:00Z',
    ...over,
  })
  const all = [
    mk(0, 'test', 'pentest', 'work'),
    mk(1, 'fix', 'emergency', 'work'),
    mk(2, 'fix', 'fix', 'verify', { start_date: undefined }),
    mk(3, 'test', 'cloud_review', 'on_hold'),
  ]
  const data = scen === 'empty' ? [] : scen === 'one' ? all.slice(0, 1) : all
  return { data, total: data.length, page: 1, per_page: 25, total_pages: 1, kinds: ['test', 'fix'] }
}

/** Tasks with a late deadline, a long title and a long owner. */
function taskPage(scen: Scenario) {
  const day = 86_400_000
  const mk = (i: number, deadlineDays: number) => ({
    id: `00000000-0000-4000-8000-00000000d0${i}`,
    action_id: `00000000-0000-4000-8000-00000000e0${i}`,
    action_key: `k${i}`,
    action_kind: 'upgrade',
    action_title: 'Upgrade the TLS libraries on the payment gateways',
    title: [
      'Rotate the shared service credentials',
      'Patch critical CVEs on the regional card scheme gateways',
      'Segment the office network',
    ][i % 3],
    description: '',
    state: 'open',
    deadline: new Date(Date.now() + deadlineDays * day).toISOString(),
    deadline_source: 'manual',
    counts: {
      total: 6,
      open: 3,
      in_progress: 1,
      fix_applied: 0,
      closed: 1,
      verified: 1,
      related: 0,
      risk_points: 120 + i,
    },
    hidden_members: 0,
    version: 1,
    created_at: '2026-10-01T00:00:00Z',
    updated_at: '2026-10-01T00:00:00Z',
  })
  const all = [mk(0, -23), mk(1, -208), mk(2, 12)]
  const data = scen === 'empty' ? [] : scen === 'one' ? all.slice(0, 1) : all
  return { data, total: data.length, page: 1, per_page: 25 }
}

/**
 * Finding approval settings with every lowering waiting (levels, second look,
 * a relaxed policy with a security pool), the floors and defaults of the
 * platform (server/pkg/domain/approvalpolicy/tier.go).
 */
function approvalsWaiting() {
  const at = new Date(Date.now() + 20 * 3600_000).toISOString()
  const tiers: Record<string, string> = {}
  const floors: Record<string, string> = {}
  const defaults: Record<string, string> = {}
  for (const cls of ['standard', 'high', 'critical']) {
    floors[`false_positive.${cls}`] = 'single'
    defaults[`false_positive.${cls}`] = 'peer'
    floors[`rule_false_positive.${cls}`] = 'peer'
    defaults[`rule_false_positive.${cls}`] = cls === 'standard' ? 'peer' : 'security'
    for (const kind of ['accepted', 'rule_accepted']) {
      floors[`${kind}.${cls}`] = cls === 'standard' ? 'peer' : 'security'
      defaults[`${kind}.${cls}`] =
        cls === 'standard' ? 'peer' : cls === 'high' ? 'security' : 'dual'
    }
  }
  tiers['false_positive.critical'] = 'dual'
  const policy = {
    tiers,
    security_pool_strict: false,
    exclude_assignee: true,
    step_up_all_tiers: false,
    max_acceptance_days: { critical: 30 },
    decide_within_days: 7,
    epss_threshold: 0.2,
    on_material_change_accepted: 'end_on_tier_rise',
    on_material_change_single_person_fp: 'flag',
  }
  return {
    backup_contact_email: 'advisor@example.com',
    fp_approval: 'all',
    pending_fp_approval: 'off',
    pending_fp_approval_at: at,
    accept_approval: 'all',
    pending_accept_approval: 'high_and_above',
    pending_accept_approval_at: at,
    second_look_percent: 5,
    pending_second_look_percent: 2,
    pending_second_look_at: at,
    policy,
    pending_policy: { ...policy, tiers: {}, exclude_assignee: false },
    pending_policy_at: at,
    floors,
    defaults,
  }
}

const ROUTE_DATA: Record<string, { url: string; body: (scen: Scenario) => unknown }[]> = {
  // Lowered protections waiting their 24 hours: the notice with its cancel.
  '/settings/approvals@waiting': [
    { url: '**/api/v1/organization/settings/finding-approvals', body: approvalsWaiting },
  ],
  '/settings/risk-scoring': [
    { url: '**/api/v1/tenants/*/settings/risk-scoring/presets', body: riskPresets },
    { url: '**/api/v1/tenants/*/settings/risk-scoring', body: riskSettings },
    { url: '**/api/v1/organization/settings/risk-scoring/last-model-change', body: modelChange },
  ],
  '/settings/scanning/scan-approval': [
    {
      url: '**/api/v1/organization/settings/scan-governance',
      body: scanGovernance,
    },
  ],
  '/settings/scanning/tool-sources': [{ url: '**/api/v1/tool-sources', body: toolSources }],
  '/exceptions': [{ url: '**/api/v1/suppressions', body: suppressions }],
  '/findings/imports': [{ url: '**/api/v1/findings/imports?*', body: receipts }],
  '/attack-surface/certificates': [
    { url: '**/api/v1/attack-surface/certificates?*', body: certificates },
    { url: '**/api/v1/attack-surface/certificates/stats*', body: certificateStats },
  ],
  '/attack-surface/changes': [{ url: '**/api/v1/easm/changes?*', body: easmChanges }],
  '/remediation': [{ url: '**/api/v1/remediation/tasks?*', body: fixPlanTasks }],
  '/campaigns': [{ url: '**/api/v1/campaigns?*', body: campaignListPage }],
  '/remediation/tasks': [
    { url: '**/api/v1/remediation/tasks?*', body: taskPage },
    { url: '**/api/v1/remediation/tasks/*', body: () => taskPage('rich').data[0] },
  ],
}

/**
 * Lists whose phone cards (or title row) are still bunched at the start
 * (`lopsided`, owner report 2026-11-20), found when the check was added. Each
 * moves onto the phone card rule (state at the end of the title line, the
 * main action or a chevron at the end of the facts line) and leaves this
 * list; it only shrinks, and a route not on it fails on its first lopsided
 * row.
 */
const LOPSIDED_DEBT = new Set([
  '/findings', // one row: a title row line holds only its end controls
  '/attack-surface/technologies',
])

/**
 * Pages whose table action buttons are cut by the table scroller's edge at
 * 1024 px (/exposures "Actions for ...", /sensors "Jobs", /settings/audit-log
 * "Result"), found when the sideways strip and scroller checks were added
 * (owner report 2026-11-20). Only the `clipped` lines about a sideways strip or
 * a scroller's edge are skipped for them. Each pins its actions and leaves this
 * list; it only shrinks, and a route not on it fails on its first such line.
 * A page tab strip is not debt: the shared strip scrolls with an edge fade
 * (owner 2026-11-21).
 */
const SIDEWAYS_DEBT = new Set([
  '/sensors', // its Jobs table only; the tab strip is the shared one
  '/exposures',
  '/settings/audit-log',
])
const SIDEWAYS_LINE = /sideways strip|scroller's edge/

/**
 * Pages whose table must fit its frame at every width: a column is dropped,
 * never cut off or scrolled sideways (owner report 2026-11-20, tool source keys).
 */
const NO_SIDE_SCROLL = new Set(['/settings/scanning/tool-sources'])

/** Scrolling frames inside main that hold more than they show. */
async function sideScrolling(page: Page): Promise<string[]> {
  return page.evaluate(() =>
    [...document.querySelectorAll('main *')]
      .filter((el) => {
        const o = getComputedStyle(el).overflowX
        return (o === 'auto' || o === 'scroll') && el.scrollWidth > el.clientWidth + 1
      })
      .map((el) => `${el.tagName.toLowerCase()} ${el.scrollWidth}>${el.clientWidth}`)
  )
}

const FULL = process.env.LAYOUT_SWEEP_FULL === '1'
/** `v2` (full MVP matrix) or `ci` (reduced): only the matrix (spec 75e) runs. */
const MATRIX = process.env.LAYOUT_MATRIX
const OUT = process.env.LAYOUT_SWEEP_OUT
const SWEEP_ROUTES: string[] = process.env.LAYOUT_SWEEP_ROUTES
  ? (
      JSON.parse(fs.readFileSync(process.env.LAYOUT_SWEEP_ROUTES, 'utf8')) as { path: string }[]
    ).map((r) => r.path)
  : []

const OVERLAYS: Record<Overlay, string> = {
  rowmenu:
    'main [data-phone-card] button[aria-haspopup]:visible, main tbody tr button[aria-haspopup]:visible',
  filters:
    'main [data-slot="filter-panel-toggle"]:visible, main [data-slot="filter-button"]:visible, main [data-slot="add-filter"]:visible',
  // A phone card, or a desktop table row that opens on click (its quick-view
  // sheet): both are opened from their padding corner (openOverlay). A task
  // or campaign card opens its sheet from its title link (its phone-card
  // wrapper has no click of its own, so it is not the trigger).
  detail:
    'main [data-phone-card]:not(:has([data-slot="task-card"], [data-slot="campaign-card"])):visible, main tbody tr.cursor-pointer:visible, main [data-slot="task-card"] a:visible, main [data-slot="campaign-card"] a:visible',
  dialog: 'main [data-slot="page-header"] button:not([aria-haspopup]):visible',
}

/**
 * The matrix opens every dialog a page offers, not only the first header
 * action (owner report 2026-12-19: /settings/integrations/scanners opened
 * "Import .nessus", its first header button, and never "Connect Tenable.sc",
 * whose choice was broken at 1440): each header button and each button that
 * declares a dialog (`aria-haspopup="dialog"`), in page order, up to
 * MAX_DIALOGS, skipping buttons whose name says they act at once.
 */
const DIALOG_TRIGGERS =
  'main [data-slot="page-header"] button:not([aria-haspopup]):visible, main button[aria-haspopup="dialog"]:visible'
const MAX_DIALOGS = 6
const ACTS_AT_ONCE =
  /^(refresh|reload|sync|export|download|delete|remove|làm mới|tải lại|đồng bộ|xuất|tải xuống|xóa|gỡ)\b/i

/** The dialog triggers the matrix opens, in page order (their indexes in DIALOG_TRIGGERS). */
async function dialogTriggers(page: Page): Promise<number[]> {
  const names = await page
    .locator(DIALOG_TRIGGERS)
    .evaluateAll((els) =>
      els.map((e) =>
        (e.getAttribute('aria-label') || e.textContent || e.getAttribute('title') || '').trim()
      )
    )
    .catch(() => [] as string[])
  return names
    .map((name, i) => ({ name, i }))
    .filter((t) => !ACTS_AT_ONCE.test(t.name))
    .map((t) => t.i)
    .slice(0, MAX_DIALOGS)
}

function variants(): Variant[] {
  const v: Variant[] = [
    { tag: 'p-en', ...PHONE, lang: 'en', theme: 'light', scen: 'rich' },
    { tag: 'p-vi', ...PHONE, lang: 'vi', theme: 'light', scen: 'rich' },
    { tag: 'd-en', ...DESKTOP, lang: 'en', theme: 'light', scen: 'rich' },
    { tag: 'l-en', ...LAPTOP, lang: 'en', theme: 'light', scen: 'rich' },
    { tag: 't-en', ...TABLET, lang: 'en', theme: 'light', scen: 'rich' },
    // 768 px: the narrowest width with a table frame (chips must fold, not cut).
    { tag: 'st-en', ...SMALL_TABLET, lang: 'en', theme: 'light', scen: 'rich' },
    { tag: 'p-en-0', ...PHONE, lang: 'en', theme: 'light', scen: 'empty' },
    { tag: 'p-en-1', ...PHONE, lang: 'en', theme: 'light', scen: 'one' },
  ]
  if (FULL) {
    v.push(
      { tag: 'p-en-dark', ...PHONE, lang: 'en', theme: 'dark', scen: 'rich' },
      { tag: 'p-vi-dark', ...PHONE, lang: 'vi', theme: 'dark', scen: 'rich' },
      { tag: 'd-vi', ...DESKTOP, lang: 'vi', theme: 'light', scen: 'rich' }
    )
  }
  for (const overlay of Object.keys(OVERLAYS) as Overlay[]) {
    v.push({ tag: `p-ov-${overlay}`, ...PHONE, lang: 'en', theme: 'light', scen: 'rich', overlay })
    // The detail sheet at its desktop width too: a side sheet is narrower
    // than the page, and its tabs and sections are walked (walkLayer).
    if (overlay === 'detail' && !FULL) {
      v.push({ tag: 'd-ov-detail', ...DESKTOP, lang: 'en', theme: 'light', scen: 'rich', overlay })
    }
    if (FULL) {
      v.push({
        tag: `d-ov-${overlay}`,
        ...DESKTOP,
        lang: 'en',
        theme: 'light',
        scen: 'rich',
        overlay,
      })
    }
  }
  // LAYOUT_SWEEP_MATRIX=1: the tablet and laptop widths of the acceptance
  // standard, each with the sidebar open and closed, in both languages and themes.
  if (process.env.LAYOUT_SWEEP_MATRIX) {
    for (const [w, h] of [
      [768, 1180],
      [820, 1180],
      [1024, 820],
      [1180, 820],
      [1280, 900],
    ]) {
      for (const sidebar of ['open', 'closed'] as const) {
        for (const lang of ['en', 'vi'] as const) {
          for (const theme of ['light', 'dark'] as const) {
            v.push({
              tag: `m${w}-${sidebar}-${lang}-${theme}`,
              width: w,
              height: h,
              lang,
              theme,
              scen: 'rich',
              sidebar,
            })
          }
        }
      }
    }
    v.push({
      tag: 'm1440-light-en',
      width: 1440,
      height: 900,
      lang: 'en',
      theme: 'light',
      scen: 'rich',
    })
  }
  // LAYOUT_SWEEP_ONLY=d-en,l-en,t-en runs just those variants (desktop widths of every route).
  const only = process.env.LAYOUT_SWEEP_ONLY?.split(',').filter(Boolean)
  return only ? v.filter((x) => only.includes(x.tag)) : v
}

const slug = (route: string) => route.replace(/\W+/g, '-').replace(/^-|-$/g, '') || 'home'

async function prepare(
  page: Page,
  v: Variant,
  baseURL: string,
  data: (page: Page, scen: Scenario) => Promise<void> = richData
) {
  await page.setViewportSize({ width: v.width, height: v.height })
  await page.context().addCookies([
    { name: 'locale', value: v.lang, url: baseURL },
    { name: 'theme', value: v.theme, url: baseURL },
    { name: 'sidebar_state', value: v.sidebar === 'closed' ? 'false' : 'true', url: baseURL },
  ])
  await page.emulateMedia({ colorScheme: v.theme, reducedMotion: 'reduce' })
  await page.addInitScript((t) => {
    try {
      localStorage.setItem('theme', t)
    } catch {
      /* storage blocked: the cookie still sets the theme */
    }
  }, v.theme)
  await data(page, v.scen)
}

/** A page that still shows its loading rows after this long is a failure of its own. */
const LOADED_MS = 45_000

/**
 * Waits for the finished page: loaded, and then unmoved for a while. On a busy
 * machine the network goes quiet before the app has started, so "no
 * placeholder" is true for a moment too early; the walk then measured a table
 * over its loading rows (its columns are chosen from the real rows) and
 * reported a header cut that no finished page has. A page that never finishes
 * fails here instead of being measured as it is.
 */
export async function settle(page: Page, loadedMs = LOADED_MS) {
  await page.waitForLoadState('networkidle', { timeout: 20_000 }).catch(() => {})
  const left = await unmoved(page, loadedMs).catch(async () => {
    // The page went to another address while it was watched: watch that one.
    await page.waitForLoadState('load', { timeout: 20_000 }).catch(() => {})
    return unmoved(page, loadedMs)
  })
  if (left) throw new Error(`still loading after ${loadedMs / 1000} s: ${left}`)
}

/**
 * '' once main is drawn, holds no loading placeholder, and its headings, table
 * headers, tabs, controls and rows kept their text and place for 600 ms. Web
 * fonts (the Vietnamese subset loads late) and enter animations change widths
 * after the page looks drawn, so both must be over too. Movement alone (a
 * ticking clock) ends the wait after 10 s, as a page may move by design; a
 * placeholder on screen does not: the answer is then what is still loading. A
 * section that loads only when it is scrolled to keeps its placeholder below
 * the fold: that alone holds the wait for 10 s.
 */
function unmoved(page: Page, loadedMs: number): Promise<string> {
  return page.evaluate(async (limit) => {
    const MARKS = '[data-slot*="skeleton"], [class*="animate-pulse"], [aria-busy="true"]'
    const PARTS = 'h1, h2, h3, th, [role="tab"], button, a, tbody tr'
    const pause = (ms: number) => new Promise((r) => setTimeout(r, ms))
    const start = performance.now()
    let before = ''
    let since = start
    let loadedAt = 0
    let belowSince = 0
    const onScreen = (el: Element) => {
      const r = el.getBoundingClientRect()
      return r.bottom > 0 && r.top < innerHeight && r.width > 0
    }
    for (;;) {
      const main = document.querySelector('main')
      const marks = Array.from(main?.querySelectorAll(MARKS) ?? [])
      const drawn = !!main && main.getBoundingClientRect().height > 0
      const now = performance.now()
      let mark = marks.find(onScreen)
      if (mark || !marks.length) belowSince = 0
      else {
        belowSince ||= now
        if (now - belowSince <= 10_000) mark = marks[0]
      }
      if (!drawn || mark) {
        before = ''
        loadedAt = 0
        if (now - start > limit) return mark ? mark.outerHTML.slice(0, 160) : 'no main'
      } else {
        loadedAt ||= now
        const shape = Array.from(main.querySelectorAll(PARTS), (el) => {
          const r = el.getBoundingClientRect()
          return `${Math.round(r.x)},${Math.round(r.y)},${Math.round(r.width)},${el.textContent?.length}`
        }).join(';')
        const entering =
          document.fonts.status !== 'loaded' ||
          document
            .getAnimations()
            .some(
              (a) => a.playState === 'running' && a.effect?.getComputedTiming().endTime !== Infinity
            )
        if (shape !== before || entering) {
          before = shape
          since = now
        } else if (now - since >= 600) return ''
        if (now - loadedAt > 10_000) return ''
      }
      await pause(100)
    }
  }, loadedMs)
}

/**
 * Opens the overlay; null when the page has none of that kind. `nth`: the
 * matrix's dialog trigger to open (an index in DIALOG_TRIGGERS).
 */
async function openOverlay(page: Page, overlay: Overlay, nth?: number): Promise<string | null> {
  const trigger =
    nth === undefined
      ? page.locator(OVERLAYS[overlay]).first()
      : page.locator(DIALOG_TRIGGERS).nth(nth)
  if (!(await trigger.count())) return null
  // A phone card opens its detail from its own surface: its centre can be a
  // link or a button of its own (the run card's findings link), so the
  // detail is opened from the card's padding corner.
  await trigger
    .click({ timeout: 5_000, ...(overlay === 'detail' ? { position: { x: 6, y: 6 } } : {}) })
    .catch(() => {})
  const layer = page
    .locator(
      '[role=dialog]:visible, [role=menu]:visible, [data-slot="sheet-content"]:visible, [data-slot="drawer-content"]:visible'
    )
    .last()
  if (
    !(await layer
      .waitFor({ timeout: 5_000 })
      .then(() => true)
      .catch(() => false))
  )
    return null
  await page.waitForTimeout(400)
  return '[role=dialog], [role=menu], [data-slot="sheet-content"], [data-slot="drawer-content"]'
}

/**
 * The inside of an open detail sheet or drawer, not only its first view
 * (owner report 2026-12-03: the sensor drawer's Tool settings tab, one tool
 * expanded, cut a row's "Override" button to "Overrid"; the pass had opened
 * the drawer on its first tab with every section folded). Each tab of the
 * layer (at most LAYER_TABS) is opened, and in it the folded sections
 * (accordion and collapsible triggers, at most LAYER_FOLDS, one level of
 * nested folds each) are opened one after another; the checks run on the
 * layer after each step. A line found in a tab or a section is prefixed with
 * where it was found, `[<tab> > <section>]`.
 */
const LAYER_TABS = 8
const LAYER_FOLDS = 4
const FOLDED =
  '[data-slot="accordion-trigger"][aria-expanded="false"]:visible, [data-slot="collapsible-trigger"][aria-expanded="false"]:visible'

function mergeBreaks(into: Breaks, found: Breaks, where: string) {
  for (const kind of BREAK_KINDS) {
    for (const line of found[kind]) {
      const l = where ? `[${where}] ${line}` : line
      if (!into[kind].includes(l) && !into[kind].includes(line)) into[kind].push(l)
    }
  }
}

export async function walkLayer(page: Page, scope: string, vi: boolean): Promise<Breaks> {
  const out = await findBreaks(page, { scope, vi })
  const layer = page.locator(`${scope.split(',').join(':visible,')}:visible`).last()
  const name = async (l: ReturnType<Page['locator']>) =>
    ((await l.innerText({ timeout: 2_000 }).catch(() => '')) || '')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 30)
  const unfold = async (where: string) => {
    for (let i = 0; i < LAYER_FOLDS; i++) {
      const fold = layer.locator(FOLDED).first()
      if (!(await fold.count())) return
      const label = await name(fold)
      await fold.click({ timeout: 3_000 }).catch(() => {})
      await settleLayer(page)
      // One level of nested folds inside what just opened.
      const inner = layer.locator(FOLDED)
      for (let j = 0, n = Math.min(await inner.count(), 2); j < n; j++) {
        await inner
          .first()
          .click({ timeout: 3_000 })
          .catch(() => {})
        await settleLayer(page)
      }
      mergeBreaks(
        out,
        await findBreaks(page, { scope, vi }),
        `${where}${where ? ' > ' : ''}${label}`
      )
      // A trigger that did not open (disabled, gone) is not tried again.
      if ((await fold.getAttribute('aria-expanded').catch(() => null)) === 'false') return
    }
  }
  const tabs = layer.locator('[role="tab"]:visible')
  const count = Math.min(await tabs.count(), LAYER_TABS)
  if (!count) {
    await unfold('')
    return out
  }
  for (let i = 0; i < count; i++) {
    const tab = tabs.nth(i)
    const label = await name(tab)
    if ((await tab.getAttribute('aria-selected')) !== 'true') {
      await tab.click({ timeout: 3_000 }).catch(() => {})
      await settleLayer(page)
      mergeBreaks(out, await findBreaks(page, { scope, vi }), label)
    }
    await unfold(label)
  }
  return out
}

/** Network, the open or fold animation, and two frames. */
async function settleLayer(page: Page) {
  await page.waitForLoadState('networkidle', { timeout: 5_000 }).catch(() => {})
  await page
    .evaluate(async () => {
      const finite = document
        .getAnimations()
        .filter((a) => a.effect?.getComputedTiming().endTime !== Infinity)
      await Promise.race([
        Promise.allSettled(finite.map((a) => a.finished)),
        new Promise((r) => setTimeout(r, 1_500)),
      ])
      await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))
    })
    .catch(() => {})
}

async function keep(testInfo: TestInfo, name: string, body: string | Buffer) {
  const file = OUT ? path.join(OUT, name) : testInfo.outputPath(name)
  fs.mkdirSync(path.dirname(file), { recursive: true })
  fs.writeFileSync(file, body)
  if (!OUT) await testInfo.attach(name, { path: file })
}

type Options = { tag: string[] }

/**
 * Where layoutMatrix runs. The default is the tenant app: each worker signs
 * the seeded owner in (fixtures/authenticated-page) and the lists get
 * richData. The platform console (web/console) passes `session: 'stored'`:
 * the page carries the session its config's global setup saved
 * (storageState), and `data` serves its lists in place of richData.
 */
type MatrixOptions = Options & {
  session?: 'tenant' | 'stored'
  data?: (page: Page, route: string, scen: Scenario) => Promise<void>
}

/** Signed-in routes: the checks of every variant, one test per route. */
export function layoutRoutes(
  title: string,
  options: Options,
  routes: string[],
  { sweepOwner = false } = {}
) {
  // A sweep names its own routes: only the lists spec runs them, once.
  const list = MATRIX
    ? []
    : process.env.LAYOUT_SWEEP_ROUTES
      ? sweepOwner
        ? SWEEP_ROUTES
        : []
      : routes
  if (!list.length) return
  test.describe(title, options, () => {
    test.describe.configure({ mode: 'parallel' })
    for (const route of list) {
      test(`${route}`, async ({ page, baseURL }, testInfo) => {
        // The detail sheet's tabs and sections (walkLayer) take up to about
        // two minutes per sheet width.
        test.setTimeout(FULL ? 600_000 : 480_000)
        const report: Record<string, Breaks | string> = {}
        for (const v of variants()) {
          await page.unrouteAll({ behavior: 'ignoreErrors' })
          await prepare(page, v, baseURL!)
          for (const extra of ROUTE_DATA[route] ?? []) {
            await page.route(extra.url, (r) =>
              r.request().method() === 'GET'
                ? r.fulfill({ json: extra.body(v.scen) })
                : r.fallback()
            )
          }
          await page.goto(route, { timeout: 60_000 }).catch(() => {})
          await settle(page)
          let scope = 'main'
          if (v.overlay) {
            const layer = await openOverlay(page, v.overlay)
            if (!layer) {
              report[v.tag] = 'no such overlay'
              continue
            }
            scope = layer
          }
          const found =
            v.overlay === 'detail'
              ? await walkLayer(page, scope, v.lang === 'vi')
              : await findBreaks(page, { scope, vi: v.lang === 'vi' })
          if (NO_SIDE_SCROLL.has(route) && !v.overlay) {
            expect.soft(await sideScrolling(page), `${route} ${v.tag}: side scroll`).toEqual([])
          }
          report[v.tag] = found
          if (OUT || formatBreaks(found).length) {
            await keep(testInfo, `${slug(route)}__${v.tag}.png`, await page.screenshot())
          }
          if (v.overlay) await page.keyboard.press('Escape').catch(() => {})
        }
        await keep(testInfo, `${slug(route)}.json`, JSON.stringify(report, null, 1))
        for (const [tag, found] of Object.entries(report)) {
          if (typeof found === 'string') continue
          for (const kind of BREAK_KINDS) {
            if (kind === 'lopsided' && LOPSIDED_DEBT.has(route)) continue
            const lines =
              kind === 'clipped' && SIDEWAYS_DEBT.has(route)
                ? found[kind].filter((l) => !SIDEWAYS_LINE.test(l))
                : found[kind]
            expect.soft(lines, `${route} ${tag}: ${kind}`).toEqual([])
          }
        }
      })
    }
  })
}

/**
 * A web origin's Web tab (the tree and the detail pane from 1024 px, the
 * drill-down list on a phone) and its endpoint detail (in the pane from
 * 1024 px, the sheet below), with tree data that is hard on the layout:
 * long segments, variable segments, five-digit counts, out-of-scope marks and
 * a long endpoint path. The origin is created through the API; its levels are
 * served by route mocks, so the check needs no crawl.
 */
const LONG = 'getting-started-with-your-account-and-first-order-history'
function pathsLevel(path: string) {
  const at = (p: string) => (path === '/' ? `/${p}` : `${path}/${p}`)
  const folder = (name: string, i: number) => ({
    name,
    path: at(name),
    param: name.startsWith('{'),
    endpoints: 10 ** (i % 5) + i,
    out_of_scope: i % 3 === 0 ? 2 : 0,
    findings: i % 2 ? 12_345 : 0,
    top_severity: i % 4 === 1 ? 'critical' : i % 2 ? 'high' : undefined,
    has_folders: i % 2 === 0,
  })
  const endpoint = (method: string, p: string, i: number) => ({
    id: `00000000-0000-4000-8000-${String(i).padStart(12, '0')}`,
    origin_asset_id: 'x',
    origin: 'https://layout.example.com',
    method,
    path_template: p,
    path_hash: 'h',
    kind: 'api',
    sources: ['crawl'],
    example_path: p,
    last_status: [200, 403, 302][i % 3],
    content_type: 'application/vnd.example.order-history+json; charset=utf-8',
    auth_state: ['none', 'required', 'unknown'][i % 3],
    technologies: [],
    labels: [],
    state: 'active',
    in_scope: i % 4 !== 0,
    param_count: i,
    first_seen_at: new Date(Date.now() - 9e8).toISOString(),
    last_seen_at: new Date(Date.now() - 3.6e6 * i).toISOString(),
    finding_count: i % 2 ? 1234 : 0,
    top_severity: i % 2 ? 'critical' : undefined,
  })
  const names = ['api', 'admin', '{int}', LONG, 'static', '{uuid}', 'account', 'docs']
  return {
    path,
    totals: {
      recorded: 4999,
      endpoints: 4321,
      hidden: 678,
      out_of_scope: 12,
      findings: 12_345,
      unrecorded_findings: 3,
      top_severity: 'critical',
      origin_findings: 7,
      capped: false,
    },
    folders: names.map(folder),
    folders_truncated: false,
    endpoints: ['GET', 'POST', 'DELETE', 'OPTIONS', 'PATCH'].map((m, i) =>
      endpoint(m, at(i % 2 ? `${LONG}/{int}/attachments/{uuid}/download` : 'orders/{int}'), i)
    ),
    endpoint_total: 5,
    page: 1,
    per_page: 50,
    node_findings: [
      {
        id: '00000000-0000-4000-8000-000000000001',
        title: `SQL injection in the order history export of ${LONG}`,
        severity: 'critical',
        status: 'new',
        path: `/api/v1/${LONG}/{int}`,
      },
    ],
    node_finding_total: 1,
  }
}

/** What the Paths views are checked at: every width and language, and the sheet. */
const PATHS_VARIANTS = () =>
  variants().filter((x) => x.scen === 'rich' && (!x.overlay || x.overlay === 'detail'))

/**
 * One test per view (variant and level), each a few seconds: a single test
 * that walked all twelve views took four minutes on a loaded box and ran into
 * its timeout. The origin is created once per test through the API.
 */

export function webOriginPaths(options: Options) {
  if (MATRIX) return
  test.describe('Layout breaks: web origin Paths', options, () => {
    test.describe.configure({ mode: 'parallel' })
    for (const v of PATHS_VARIANTS()) {
      for (const name of ['root', 'level'] as const) {
        test(`/assets/[id]?tab=web ${name} ${v.tag}`, async ({ page, baseURL }, testInfo) => {
          test.setTimeout(90_000)
          await page.goto('/assets', { timeout: 60_000 })
          const created = await page.evaluate(async () => {
            const csrf = document.cookie.match(/(?:^|; )csrf_token=([^;]+)/)?.[1] ?? ''
            const res = await fetch('/api/v1/assets', {
              method: 'POST',
              credentials: 'same-origin',
              headers: {
                'Content-Type': 'application/json',
                'X-CSRF-Token': decodeURIComponent(csrf),
              },
              body: JSON.stringify({
                name: `https://layout-${Date.now()}-${Math.random().toString(36).slice(2, 8)}.example.com`,
                type: 'service',
                sub_type: 'http',
                criticality: 'medium',
              }),
            })
            return { status: res.status, body: await res.json().catch(() => null) }
          })
          const id = (created.body as { id?: string } | null)?.id
          test.skip(!id, `could not create a web origin: ${created.status}`)
          const route = `/assets/${id}?tab=web`
          const url = name === 'root' ? route : `${route}&path=${encodeURIComponent('/api/{int}')}`
          await prepare(page, v, baseURL!)
          await page.route('**/api/v1/assets/*/web-paths**', (r) =>
            r.fulfill({
              json: pathsLevel(new URL(r.request().url()).searchParams.get('path') ?? '/'),
            })
          )
          await page.route('**/api/v1/web-endpoints/*', (r) =>
            r.fulfill({ json: { ...pathsLevel('/api').endpoints[1], origin_asset_id: id } })
          )
          await page.route('**/api/v1/web-endpoints/*/parameters', (r) =>
            r.fulfill({
              json: {
                data: [
                  {
                    location: 'query',
                    name: 'redirect_uri_for_the_order_history_export',
                    required: true,
                    risk_hints: ['ssrf_candidate', 'redirect'],
                    sources: ['crawl'],
                  },
                ],
              },
            })
          )
          await page.goto(url, { timeout: 60_000 }).catch(() => {})
          await settle(page)
          let scope = 'main'
          if (v.overlay) {
            // The endpoint detail: a phone list row opens the sheet, a table
            // row replaces the node pane (from 1024 px, no overlay).
            const row = page.locator('main [data-testid=path-drill] button, main tbody tr').first()
            test.skip(!(await row.count()), 'no such overlay')
            await row.click().catch(() => {})
            await page
              .locator('[role=dialog]:visible, main [data-testid=endpoint-detail]')
              .last()
              .waitFor({ timeout: 5_000 })
              .catch(() => {})
            await page.waitForTimeout(400)
            scope = (await page.locator('[role=dialog]:visible').count()) ? '[role=dialog]' : 'main'
          }
          const found = await findBreaks(page, { scope, vi: v.lang === 'vi' })
          if (OUT || formatBreaks(found).length) {
            await keep(testInfo, `asset-paths-${name}__${v.tag}.png`, await page.screenshot())
          }
          await keep(testInfo, `asset-paths-${name}__${v.tag}.json`, JSON.stringify(found, null, 1))
          for (const kind of BREAK_KINDS)
            expect.soft(found[kind], `paths ${name}-${v.tag}: ${kind}`).toEqual([])
        })
      }
    }
  })
}

/**
 * Detail pages on the shared detail kit (header, page tabs, overlays): a
 * record made through the API, or served by route mocks with long names, at
 * 390 px (light, dark, en, vi), 1024 and 1440 px, plus the header's More menu
 * on a phone.
 */
const DETAIL_VARIANTS: Variant[] = [
  { tag: 'p-en', ...PHONE, lang: 'en', theme: 'light', scen: 'rich' },
  { tag: 'p-vi', ...PHONE, lang: 'vi', theme: 'light', scen: 'rich' },
  { tag: 'p-en-dark', ...PHONE, lang: 'en', theme: 'dark', scen: 'rich' },
  { tag: 't-en', ...TABLET, lang: 'en', theme: 'light', scen: 'rich' },
  { tag: 't-vi', ...TABLET, lang: 'vi', theme: 'light', scen: 'rich' },
  { tag: 'd-en', ...DESKTOP, lang: 'en', theme: 'light', scen: 'rich' },
  { tag: 'd-vi', ...DESKTOP, lang: 'vi', theme: 'light', scen: 'rich' },
  { tag: 'p-ov-more', ...PHONE, lang: 'en', theme: 'light', scen: 'rich', overlay: 'rowmenu' },
]
const DETAIL_MORE = 'main [data-slot="detail-more"] button:visible'

const SYNTH_CVE = 'CVE-2024-3094'
function cveExposure() {
  return {
    cve_id: SYNTH_CVE,
    in_catalog: true,
    verdict: 'confirmed',
    findings: {
      total: 31,
      active: 27,
      by_status: { new: 9, confirmed: 10, in_progress: 8, resolved: 4 },
      by_priority: { P0: 3, P1: 8, P2: 16 },
      worst_priority: 'P0',
      in_task: 18,
      not_in_task: 9,
    },
    assets: { impacted: 14, crown_jewels: 1, internet_facing: 3, with_findings: 14 },
    possible: { assets: 5, products: [`xz-utils-${LONG}`] },
    not_affected: { assets: 22, products: ['xz-utils'] },
    components: [
      {
        product_id: 'p1',
        name: `xz-utils-${LONG}`,
        purl: `pkg:deb/debian/xz-utils-${LONG}@5.6.0`,
        version: '5.6.0',
        fixed_versions: ['5.6.2'],
        recommended_fix: '5.6.2',
        assets: 12,
        active_findings: 23,
      },
    ],
    upgrades: [
      {
        product_id: 'p1',
        name: `xz-utils-${LONG}`,
        target: '5.6.2',
        major_change: false,
        fixes_findings: 23,
        on_assets: 12,
        no_fix_findings: 0,
      },
    ],
    sources: [
      { name: 'Weekly scanner run', source: 'scan', assets: 11 },
      { name: `Component inventory of ${LONG}`, source: 'sbom', assets: 6 },
    ],
    single_source_assets: 4,
    timeline: {
      first_seen_at: '2026-10-02T08:00:00Z',
      last_seen_at: '2026-11-18T08:00:00Z',
      last_fixed_at: '2026-11-06T08:00:00Z',
      fixed: 41,
      reopened: 2,
      last_reopened_at: '2026-11-02T08:00:00Z',
    },
    intel: {
      aliases: [{ id: 'GHSA-rxwq-x6h5-x525', source: 'ghsa', synced_at: '2026-11-18T08:00:00Z' }],
      cwes: ['CWE-506'],
      feeds: [{ source: 'kev', last_sync_at: '2026-11-20T08:00:00Z', status: 'ok' }],
    },
    epss_trend: [
      { date: '2026-11-01', score: 0.7 },
      { date: '2026-11-15', score: 0.84 },
    ],
  }
}
function cveCatalog() {
  return {
    id: '00000000-0000-4000-8000-0000000000c1',
    cve_id: SYNTH_CVE,
    title: `Malicious code in the release archives of a compression library used by ${LONG}`,
    description: `The upstream release archives carry code that changes the build of ${LONG}.`,
    severity: 'critical',
    cvss_score: 10,
    epss_score: 0.84,
    exploit_available: true,
    exploit_maturity: 'functional',
    fixed_versions: ['5.6.2'],
    published_at: '2024-03-29T00:00:00Z',
    status: 'open',
    risk_score: 95,
  }
}
function cveAssets() {
  return {
    data: Array.from({ length: 3 }, (_, i) => ({
      asset_id: `00000000-0000-4000-8000-00000000a00${i}`,
      name: `build-${i}.${LONG}.example.com`,
      asset_type: 'host',
      criticality: 'high',
      crown_jewel: i === 0,
      internet_facing: i < 2,
      owner: 'Platform team',
      open_findings: 3,
      total_findings: 4,
      worst_priority: 'P0',
      worst_severity: 'critical',
      last_seen_at: '2026-11-18T08:00:00Z',
    })),
    total: 3,
    page: 1,
    per_page: 20,
    total_pages: 1,
  }
}

interface DetailCase {
  name: string
  tabs: string[]
  /** The page's URL, made in the browser (an API create) or a fixed one; null skips. */
  url: (page: Page) => Promise<string | null>
  mocks?: { url: string; body: () => unknown }[]
}

const DETAIL_CASES: DetailCase[] = [
  {
    name: 'pentest-campaign',
    tabs: ['overview', 'findings', 'scope', 'team'],
    url: async (page) => {
      await page.goto('/campaigns', { timeout: 60_000 })
      const id = await page.evaluate(async (long) => {
        const csrf = document.cookie.match(/(?:^|; )csrf_token=([^;]+)/)?.[1] ?? ''
        const res = await fetch('/api/v1/pentest/campaigns', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': decodeURIComponent(csrf) },
          body: JSON.stringify({
            name: `Payments API of ${long}, fourth quarter retest`,
            client_name: `Example Holdings, the regional payments unit of ${long}`,
            methodology: 'OWASP testing guide',
            objectives: ['Reach card data', 'Bypass authorization'],
            tags: ['pci', 'api'],
            targets: ['web_app', 'api'],
          }),
        })
        const body = (await res.json().catch(() => null)) as { id?: string } | null
        return body?.id ?? null
      }, LONG)
      return id ? `/campaigns/${id}` : null
    },
  },
  {
    name: 'vulnerability',
    tabs: ['summary', 'where', 'remediation', 'intel', 'timeline'],
    url: async () => `/vulnerabilities/${SYNTH_CVE}`,
    mocks: [
      { url: `**/api/v1/vulnerability-exposures/${SYNTH_CVE}/assets**`, body: cveAssets },
      { url: `**/api/v1/vulnerability-exposures/${SYNTH_CVE}`, body: cveExposure },
      { url: `**/api/v1/vulnerabilities/cve/${SYNTH_CVE}`, body: cveCatalog },
    ],
  },
  {
    // The seed's first scan (its runs, schedule and targets are real rows).
    name: 'scan',
    tabs: ['runs', 'configuration', 'details'],
    url: async (page) => {
      await page.goto('/scans', { timeout: 60_000 })
      const id = await page.evaluate(async () => {
        const res = await fetch('/api/v1/scans?page=1&per_page=1', { credentials: 'same-origin' })
        const body = (await res.json().catch(() => null)) as { data?: { id: string }[] } | null
        return body?.data?.[0]?.id ?? null
      })
      return id ? `/scans/${id}` : null
    },
  },
]

export function detailPages(options: Options) {
  test.describe('Layout breaks: detail pages', options, () => {
    test.describe.configure({ mode: 'parallel' })
    for (const c of process.env.LAYOUT_SWEEP_ROUTES ? [] : DETAIL_CASES) {
      test(`detail ${c.name}`, async ({ page, baseURL }, testInfo) => {
        test.setTimeout(FULL ? 600_000 : 300_000)
        const route = await c.url(page)
        test.skip(!route, `could not make a ${c.name} record`)
        const report: Record<string, Breaks | string> = {}
        for (const v of DETAIL_VARIANTS) {
          await page.unrouteAll({ behavior: 'ignoreErrors' })
          await prepare(page, v, baseURL!)
          for (const m of c.mocks ?? []) {
            await page.route(m.url, (r) =>
              r.request().method() === 'GET' ? r.fulfill({ json: m.body() }) : r.fallback()
            )
          }
          // Every tab at the phone widths in en; the first tab elsewhere.
          const tabs = v.tag === 'p-en' || v.tag === 'p-en-dark' ? c.tabs : c.tabs.slice(0, 1)
          for (const tab of tabs) {
            const key = c.name === 'pentest-campaign' ? 'view' : 'tab'
            await page.goto(`${route}?${key}=${tab}`, { timeout: 60_000 }).catch(() => {})
            await settle(page)
            let scope = 'main'
            if (v.overlay) {
              const more = page.locator(DETAIL_MORE).first()
              if (!(await more.count())) {
                report[`${tab}-${v.tag}`] = 'no such overlay'
                continue
              }
              await more.click().catch(() => {})
              await page.waitForTimeout(400)
              scope = '[role=dialog], [role=menu], [data-slot="drawer-content"]'
            }
            const found = await findBreaks(page, { scope, vi: v.lang === 'vi' })
            report[`${tab}-${v.tag}`] = found
            if (OUT || formatBreaks(found).length) {
              await keep(
                testInfo,
                `detail-${c.name}-${tab}__${v.tag}.png`,
                await page.screenshot({ fullPage: !v.overlay })
              )
            }
            if (v.overlay) await page.keyboard.press('Escape').catch(() => {})
          }
        }
        await keep(testInfo, `detail-${c.name}.json`, JSON.stringify(report, null, 1))
        for (const [tag, found] of Object.entries(report)) {
          if (typeof found === 'string') continue
          for (const kind of BREAK_KINDS)
            expect.soft(found[kind], `${c.name} ${tag}: ${kind}`).toEqual([])
        }
      })
    }
  })
}

/** Entry pages a person opens signed out. */
/**
 * The finding page's facts rail (owner report 2026-11-22, 2000 px, dark): the
 * Watchers row showed a chevron and then a bell button past the rail's right
 * edge. At every width and language, no control of any rail row may sit past
 * the row's value column, and no row may scroll sideways.
 */
export function findingRail(options: Options) {
  test.describe('Layout breaks: finding rail', options, () => {
    const RAIL_WIDTHS = [390, 1024, 1280, 1440, 2000]
    test('/findings/[id] rail rows stay inside the rail', async ({ page, baseURL }, testInfo) => {
      test.setTimeout(240_000)
      const res = page.waitForResponse((r) => isFindingsList(r.url()) && r.ok(), {
        timeout: 60_000,
      })
      await page.goto('/findings')
      const list = (await (await res).json()) as { data?: { id: string }[] }
      const id = list.data?.[0]?.id
      test.skip(!id, 'Needs a finding')
      const report: Record<string, string[]> = {}
      for (const width of RAIL_WIDTHS) {
        for (const lang of ['en', 'vi'] as const) {
          for (const theme of ['light', 'dark'] as const) {
            if (width !== 2000 && width !== 390 && (lang === 'vi' || theme === 'dark')) continue
            await page.setViewportSize({ width, height: width === 390 ? 844 : 1000 })
            await page.context().addCookies([
              { name: 'locale', value: lang, url: baseURL! },
              { name: 'theme', value: theme, url: baseURL! },
            ])
            await page.emulateMedia({ colorScheme: theme, reducedMotion: 'reduce' })
            await page.goto(`/findings/${id}`, { timeout: 60_000 })
            await page
              .getByTestId('watchers-summary')
              .waitFor({ timeout: 45_000 })
              .catch(() => {})
            await settle(page)
            // Phone folds the rows after the first group: open the fold.
            const fold = page.locator('[data-slot="property-fold"][aria-expanded="false"]')
            if (
              await fold
                .first()
                .isVisible()
                .catch(() => false)
            )
              await fold.first().click()
            const bad = await page.evaluate(() => {
              const out: string[] = []
              const rows = document.querySelectorAll('main [data-slot="property-row"]')
              for (const row of rows) {
                const dd = row.querySelector('dd')
                const box = (dd ?? row).getBoundingClientRect()
                const label = row.querySelector('dt')?.textContent?.trim() ?? '?'
                if (row.scrollWidth > row.clientWidth + 1)
                  out.push(`${label}: row scrolls sideways`)
                for (const el of row.querySelectorAll('button, a, input, [role=button]')) {
                  const r = el.getBoundingClientRect()
                  if (r.width === 0) continue
                  if (r.right > box.right + 1 || r.right > window.innerWidth)
                    out.push(
                      `${label}: ${el.tagName.toLowerCase()} ends at ${Math.round(r.right)} past ${Math.round(Math.min(box.right, window.innerWidth))}`
                    )
                }
              }
              return out
            })
            const tag = `${width}-${lang}-${theme}`
            report[tag] = bad
            await keep(testInfo, `finding-rail__${tag}.png`, await page.screenshot())
          }
        }
      }
      await keep(testInfo, 'finding-rail.json', JSON.stringify(report, null, 1))
      for (const [tag, bad] of Object.entries(report)) expect.soft(bad, `rail ${tag}`).toEqual([])
    })
  })
}

/**
 * A context with no session. In the test runner `browser.newContext()` takes
 * the project's options, the signed-in `storageState` of the fixture among
 * them, so a bare new context was signed in and /login showed the dashboard.
 */
const SIGNED_OUT = { cookies: [], origins: [] }

export function layoutSignedOut(options: Options, routes: string[]) {
  test.describe('Layout breaks, signed out', options, () => {
    test.describe.configure({ mode: 'parallel' })
    for (const route of process.env.LAYOUT_SWEEP_ROUTES || MATRIX ? [] : routes) {
      test(`${route}`, async ({ browser, baseURL }, testInfo) => {
        test.setTimeout(120_000)
        const report: Record<string, Breaks> = {}
        for (const v of variants().filter((x) => !x.overlay && x.scen === 'rich')) {
          const context = await browser.newContext({ baseURL, storageState: SIGNED_OUT })
          const page = await context.newPage()
          await prepare(page, v, baseURL!)
          await page.goto(route, { timeout: 60_000 }).catch(() => {})
          await settle(page)
          report[v.tag] = await findBreaks(page, { scope: 'main', vi: v.lang === 'vi' })
          if (OUT || formatBreaks(report[v.tag]).length) {
            await keep(testInfo, `signed-out-${slug(route)}__${v.tag}.png`, await page.screenshot())
          }
          await context.close()
        }
        await keep(testInfo, `signed-out-${slug(route)}.json`, JSON.stringify(report, null, 1))
        for (const [tag, found] of Object.entries(report)) {
          for (const kind of BREAK_KINDS)
            expect.soft(found[kind], `${route} ${tag}: ${kind}`).toEqual([])
        }
      })
    }
  })
}

/**
 * MVP acceptance v2 matrix (helpers/layout-matrix.ts):
 *   LAYOUT_MATRIX=v2 LAYOUT_ROUTES=/my-work,/findings/[id] [LAYOUT_WIDTHS=1024,1920] [LAYOUT_SWEEP_OUT=<dir>]
 * One test per route and width. Each width runs light and dark in en and vi;
 * from 1024 to 1280 px with the sidebar expanded and collapsed (the stored
 * preference); at 390 and 1440 px also empty and one-row data and the main
 * overlays, the dialog overlay once per dialog the page offers (DIALOG_TRIGGERS:
 * `ov-dialog`, `ov-dialog-2`, ...). `[id]` takes the first row of the matching list. Every variant is
 * screenshotted to <dir>/<route-slug>/<tag>.png, and the findings of the
 * spec-75 detectors and the v2 detectors go to <dir>/<route-slug>/w<width>.json.
 * LAYOUT_MATRIX=ci runs the reduced widths 390, 1024, 1440 and 1920.
 */
export function layoutMatrix({ session = 'tenant', data, ...options }: MatrixOptions) {
  if (!MATRIX) return
  // The tenant fixture only adds the sign-in to the same page fixture.
  const t = session === 'stored' ? storedSessionTest : (test as unknown as typeof storedSessionTest)
  t.describe('Layout matrix', options, () => {
    t.describe.configure({ mode: 'parallel' })
    const routes = (process.env.LAYOUT_ROUTES ?? '').split(',').filter(Boolean)
    for (const route of routes) {
      for (const size of matrixWidths(MATRIX)) {
        t(`${route} @${size.width}`, async ({ page: signedIn, browser, baseURL }, testInfo) => {
          t.setTimeout(900_000)
          const signedOut = isSignedOutRoute(route)
          // A state opened by another seeded account signs in on its own context.
          const state = ROUTE_STATES[route]
          const as = state?.as ? state.as() : undefined
          t.skip(as === null, `the stack printed no account for ${route}`)
          const ctx =
            signedOut || as ? await browser.newContext({ baseURL, storageState: SIGNED_OUT }) : null
          const page = ctx ? await ctx.newPage() : signedIn
          if (as) await signInAs(page, as)
          const url = signedOut ? statePath(route) : await resolveRoute(page, statePath(route))
          t.skip(!url, `no row to open for ${route}`)
          const vs: (Variant & DialogPick & { sidebar?: 'open' | 'closed' })[] = []
          for (const theme of ['light', 'dark'] as const)
            for (const lang of ['en', 'vi'] as const)
              for (const sidebar of !signedOut && SIDEBAR_WIDTHS.includes(size.width)
                ? (['open', 'closed'] as const)
                : [undefined])
                vs.push({
                  tag: `w${size.width}-${theme}-${lang}${sidebar ? `-sb-${sidebar}` : ''}`,
                  ...size,
                  lang,
                  theme,
                  scen: 'rich',
                  sidebar,
                })
          if (OVERLAY_WIDTHS.includes(size.width)) {
            for (const scen of ['empty', 'one'] as const)
              vs.push({
                tag: `w${size.width}-light-en-${scen}`,
                ...size,
                lang: 'en',
                theme: 'light',
                scen,
              })
            for (const overlay of Object.keys(OVERLAYS) as Overlay[])
              vs.push({
                tag: `w${size.width}-light-en-ov-${overlay}`,
                ...size,
                lang: 'en',
                theme: 'light',
                scen: 'rich',
                overlay,
              })
          }
          if (DETAIL_OVERLAY_WIDTHS.includes(size.width) && !signedOut)
            vs.push({
              tag: `w${size.width}-light-en-sb-open-ov-detail`,
              ...size,
              lang: 'en',
              theme: 'light',
              scen: 'rich',
              sidebar: 'open',
              overlay: 'detail',
            })
          const dir = routeSlug(route)
          const report: Record<string, (Breaks & MatrixBreaks) | string> = {}
          for (const v of vs) {
            await page.unrouteAll({ behavior: 'ignoreErrors' })
            await prepare(page, v, baseURL!, data ? (p, scen) => data(p, route, scen) : richData)
            if (v.sidebar)
              await page
                .context()
                .addCookies([
                  { name: 'sidebar_state', value: String(v.sidebar === 'open'), url: baseURL! },
                ])
            for (const extra of data ? [] : (ROUTE_DATA[route] ?? [])) {
              await page.route(extra.url, (r) =>
                r.request().method() === 'GET'
                  ? r.fulfill({ json: extra.body(v.scen) })
                  : r.fallback()
              )
            }
            // A link page drops its token from the address: a goto that only
            // adds the fragment back would not load the page again.
            if (url!.includes('#')) await page.goto('about:blank').catch(() => {})
            await page.goto(url!, { timeout: 60_000 }).catch(() => {})
            await settle(page)
            // The page itself, not where a session or a missing one sent it.
            // Compare with the path resolveRoute produced (`/assets/01a2…`), not
            // the template (`/assets/[id]`), so a redirect such as a bounce to
            // /login still fails while an id route that opened passes.
            const want = openedPath(url!)
            expect.soft(new URL(page.url()).pathname, `${route} ${v.tag}: opened`).toBe(want)
            const act = ROUTE_STATES[route]?.act
            if (act) {
              await act(page).catch(() => {})
              await settle(page)
            }
            let scope = 'main'
            // A state whose act opened an overlay (an editor dialog) is
            // measured in it; the matrix overlays are not opened over it.
            const stateLayer = ROUTE_STATES[route]?.layer
            if (stateLayer) {
              const opened = await page
                .locator(`${stateLayer}:visible`)
                .first()
                .isVisible()
                .catch(() => false)
              if (!opened || v.overlay) {
                report[v.tag] = 'no such overlay'
                continue
              }
              scope = stateLayer
            }
            if (v.overlay === 'dialog' && v.nth === undefined) {
              // Every dialog of the page: this variant opens the first, and one
              // variant per further trigger joins the list (same width and data).
              const picks = await dialogTriggers(page)
              if (!picks.length) {
                report[v.tag] = 'no such overlay'
                continue
              }
              v.nth = picks[0]
              for (const [k, nth] of picks.slice(1).entries())
                vs.push({ ...v, tag: `${v.tag}-${k + 2}`, nth })
            }
            if (v.overlay) {
              const layer = await openOverlay(page, v.overlay, v.nth)
              if (!layer) {
                report[v.tag] = 'no such overlay'
                continue
              }
              scope = layer
            }
            report[v.tag] = {
              ...(await findBreaks(page, { scope, vi: v.lang === 'vi' })),
              ...(await findMatrixBreaks(page, { scope })),
            }
            // One size per row: measured on the page itself (probeRowMix
            // leaves overlays out).
            if (scope === 'main')
              (report[v.tag] as Breaks & MatrixBreaks).sizeMismatch = (
                await probeRowMix(page, { fonts: true })
              ).map(formatMixedRow)
            // The shell scrolls inside its content column, not the document, so
            // a full-page screenshot stopped at the window. The window grows
            // by the page scrollers' full height for the picture (the checks
            // above ran at the real height), up to 12000 px. The page
            // scrollers are named, not inferred: the shell's `#content` (the
            // app's MainRegion `main#content` and the console's content
            // region `div#content`, both the skip link's target) and the
            // document. Any other
            // scroller (a boxed list inside the page) keeps its box: growing
            // the window by its height left a screen of empty page under it.
            const tall =
              v.overlay || stateLayer
                ? 0
                : await page.evaluate(() =>
                    Math.max(
                      0,
                      ...[document.querySelector('#content'), document.scrollingElement].map((e) =>
                        e ? e.scrollHeight - e.clientHeight : 0
                      )
                    )
                  )
            if (tall > 0)
              await page.setViewportSize({
                width: v.width,
                height: Math.min(v.height + tall, 12_000),
              })
            // Charts animate in (and again after the resize above): wait for
            // them to settle so the picture is the finished chart, not a frame.
            if (await page.locator('main .recharts-surface').count())
              await page.waitForTimeout(2000)
            const found = report[v.tag]
            if (tall > 0 && typeof found !== 'string')
              found.emptyTail = await findEmptyTail(page, v.height)
            await keep(
              testInfo,
              `${dir}/${v.tag}.png`,
              await page.screenshot({ fullPage: !v.overlay && !stateLayer, timeout: 30_000 })
            )
            if (tall > 0) await page.setViewportSize({ width: v.width, height: v.height })
            // controlDeadRoom's menus, at the default desktop size: an overlay
            // that is a menu (the row menu) is measured as it stands; on the
            // page itself (light theme) each select and menu trigger of main
            // is opened in turn, after the picture.
            if (typeof found !== 'string' && v.width === CONTROL_DEAD_ROOM_WIDTH) {
              if (v.overlay) found.controlDeadRoom.push(...(await findMenuDeadRoom(page)))
              else if (!stateLayer && v.theme === 'light')
                found.controlDeadRoom.push(...(await probeMenuDeadRoom(page)))
            }
            if (v.overlay || stateLayer) await page.keyboard.press('Escape').catch(() => {})
          }
          await keep(testInfo, `${dir}/w${size.width}.json`, JSON.stringify(report, null, 1))
          await ctx?.close()
          for (const [tag, found] of Object.entries(report)) {
            if (typeof found === 'string') continue
            if (route in FRAME_FULL_BLEED) found.frameEdges = []
            for (const kind of [...BREAK_KINDS, ...MATRIX_KINDS])
              expect.soft(found[kind], `${route} ${tag}: ${kind}`).toEqual([])
          }
        })
      }
    }
  })
}

/**
 * The Filters button and the search field are one joined control on every list
 * (owner report 2026-11-22, /scope, 390 px, dark): the button is found by its
 * own slot inside the field, its outer corners are round and its inner ones
 * square, the field's start is square, both are one height and the two
 * borders meet in one line. A Radix trigger around the button once replaced
 * its slot, so /scope kept four round corners and a doubled seam.
 */
export function joinedFilterControl(options: Options) {
  test.describe('Layout breaks: joined filter control', options, () => {
    for (const route of ['/scope', '/findings']) {
      for (const v of variants().filter((x) => !x.overlay && x.scen === 'rich')) {
        // /findings has the facet panel toggle from lg: no joined button there.
        if (v.width > 400 && route === '/findings') continue
        test(`${route} ${v.tag}`, async ({ page, baseURL }) => {
          test.setTimeout(90_000)
          await prepare(page, v, baseURL!)
          await page.goto(route, { timeout: 60_000 })
          await settle(page)
          const joined = await page.evaluate(() => {
            const root = document.querySelector('[data-slot="list-search"]')
            const btn = root?.querySelector<HTMLElement>(':scope > [data-slot="filter-button"]')
            const inp = root?.querySelector<HTMLElement>('[data-slot="list-search-input"]')
            if (!btn || !inp) return null
            const b = btn.getBoundingClientRect()
            const i = inp.getBoundingClientRect()
            const bs = getComputedStyle(btn)
            const is = getComputedStyle(inp)
            return {
              height: [b.height, i.height],
              seam: i.left - b.right,
              btnRadius: [bs.borderTopRightRadius, bs.borderBottomRightRadius],
              inpRadius: [is.borderTopLeftRadius, is.borderBottomLeftRadius],
            }
          })
          expect(joined, 'the filter button sits inside the search field').not.toBeNull()
          expect(joined!.height[0]).toBe(joined!.height[1])
          expect(joined!.btnRadius).toEqual(['0px', '0px'])
          expect(joined!.inpRadius).toEqual(['0px', '0px'])
          // One shared border line: the field overlaps the button by its 1px border.
          expect(joined!.seam).toBe(-1)
        })
      }
    }
  })
}

/**
 * The quick-view sheet of a task and of a campaign, opened by the `?task=` and
 * `?campaign=` links with the list mocks of the lists above: side sheet from
 * md, bottom sheet on a phone. 390 px (en and vi), 1024 and 1440 px (en).
 */
export function remediationSheets(options: Options) {
  const cases = [
    {
      route: '/remediation/tasks',
      param: 'task',
      id: '00000000-0000-4000-8000-00000000d00',
      one: 'tasks',
    },
  ]
  test.describe('Layout breaks: remediation sheets', options, () => {
    test.describe.configure({ mode: 'parallel' })
    for (const c of process.env.LAYOUT_SWEEP_ROUTES ? [] : cases) {
      test(`${c.route} sheet`, async ({ page, baseURL }, testInfo) => {
        test.setTimeout(240_000)
        const report: Record<string, Breaks | string> = {}
        const sheets = ['p-en', 'p-vi', 'd-en', 't-en']
        for (const v of variants().filter((x) => sheets.includes(x.tag))) {
          await page.unrouteAll({ behavior: 'ignoreErrors' })
          await prepare(page, v, baseURL!)
          const list = (ROUTE_DATA[c.route] ?? [])[0]
          const body = list.body(v.scen) as { data: { id: string }[] }
          const detail = body.data.find((x) => x.id === c.id)
          const members = { data: [], total: 0, page: 1, per_page: 8 }
          for (const [url, json] of [
            [list.url, body],
            [`**/api/v1/remediation/${c.one}/${c.id}`, detail],
            [`**/api/v1/remediation/${c.one}/${c.id}/members?*`, members],
          ] as const) {
            await page.route(url, (r) =>
              r.request().method() === 'GET' ? r.fulfill({ json }) : r.fallback()
            )
          }
          await page.goto(`${c.route}?${c.param}=${c.id}`, { timeout: 60_000 }).catch(() => {})
          await settle(page)
          const scope = '[role=dialog]'
          const open = await page
            .locator('[role=dialog]:visible')
            .first()
            .waitFor({ timeout: 10_000 })
            .then(() => true)
            .catch(() => false)
          if (!open)
            await keep(testInfo, `sheet-${c.param}__${v.tag}-closed.png`, await page.screenshot())
          expect(open, `${c.route} ${v.tag}: the sheet opens from the link`).toBe(true)
          await page.waitForTimeout(500)
          const found = await findBreaks(page, { scope, vi: v.lang === 'vi' })
          report[v.tag] = found
          if (OUT || formatBreaks(found).length) {
            await keep(testInfo, `sheet-${c.param}__${v.tag}.png`, await page.screenshot())
          }
        }
        await keep(testInfo, `sheet-${c.param}.json`, JSON.stringify(report, null, 1))
        for (const [tag, found] of Object.entries(report)) {
          if (typeof found === 'string') continue
          for (const kind of BREAK_KINDS)
            expect.soft(found[kind], `${c.param} sheet ${tag}: ${kind}`).toEqual([])
        }
      })
    }
  })
}
