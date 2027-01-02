/**
 * Scoping readiness: is the program's scope written down for this cycle? One
 * row per ctem.org scoping artifact, each with the page that fixes it. These
 * are readiness checks, not a score (ctem.org warns against vanity metrics);
 * outcome metrics live in Program Health.
 *
 * Pure, so the rules are unit-tested.
 */
import type { ScopingSummary } from './api'
import type { useTranslation } from '@/context/i18n-provider'
import type { MetricStripItem } from '@/features/shared/components/metric-strip'
import { cycleTimeline } from '@/features/cycles/cycle-format'

type Translate = ReturnType<typeof useTranslation>['t']

export interface ReadinessRow {
  key: string
  label: string
  ready: boolean
  /** What was measured, e.g. "3 of 9" (already translated). */
  value: string
  /** The page that fixes it, and the verb on its button. */
  href: string
  action: string
  /** Module the row is about; hidden when that module is off. */
  module?: string
}

const SEP = ', '

/** A figure counted over the reader's part only says so. */
function inPart(s: ScopingSummary, value: string, t: Translate): string {
  return s.scoped ? t('scoping.part.value', '{value} in your part', { value }) : value
}

/** What the reader may change. A step they may not do is not offered. */
export interface ScopingMay {
  scope: boolean
  assets: boolean
  services: boolean
  owners: boolean
}

const MAY_ALL: ScopingMay = { scope: true, assets: true, services: true, owners: true }

export function readinessRows(
  s: ScopingSummary,
  t: Translate,
  may: ScopingMay = MAY_ALL
): ReadinessRow[] {
  const cycle = s.active_cycle
  const active = cycle?.status === 'active'
  const charterWritten = !!cycle && cycle.objectives + cycle.success_criteria > 0
  const cj = s.crown_jewels
  const svc = s.business_services
  const assets = s.assets
  const tm = s.threat_models
  const of = (n: number, total: number) =>
    t('scoping.readiness.ofTotal', '{n} of {total}', { n, total })
  const noCycle = t('scoping.readiness.noCycle', 'No cycle')

  return [
    {
      key: 'cycle',
      label: t('scoping.readiness.cycle.label', 'Cycle active with a charter'),
      ready: active && charterWritten,
      value: cycle
        ? [
            cycle.name,
            t(`scoping.cycleStatus.${cycle.status}`, cycle.status),
            ...(charterWritten ? [] : [t('scoping.readiness.cycle.noCharter', 'no charter')]),
          ].join(SEP)
        : noCycle,
      href: cycle ? `/cycles/${cycle.id}` : '/cycles',
      action: cycle
        ? t('scoping.readiness.action.open', 'Open')
        : t('scoping.readiness.action.start', 'Start'),
      module: 'ctem_cycles',
    },
    {
      key: 'crown_jewels',
      label: t('scoping.readiness.crownJewels.label', 'Crown jewels identified'),
      ready: cj.total > 0,
      value: inPart(
        s,
        t('scoping.readiness.assetCount', '{n, plural, one {# asset} other {# assets}}', {
          n: cj.total,
        }),
        t
      ),
      href: '/crown-jewels',
      action:
        cj.total > 0
          ? t('scoping.readiness.action.review', 'Review')
          : s.scoped || !may.assets
            ? t('scoping.readiness.action.open', 'Open')
            : t('scoping.readiness.action.designate', 'Designate'),
    },
    {
      key: 'crown_jewel_owners',
      label: t('scoping.readiness.owners.label', 'Crown jewels have an owner'),
      ready: cj.total > 0 && cj.with_owner >= cj.total,
      value: inPart(s, of(cj.with_owner, cj.total), t),
      href: '/assets?is_crown_jewel=true&has_owner=false',
      action: may.owners
        ? t('scoping.readiness.action.assign', 'Assign')
        : t('scoping.readiness.action.open', 'Open'),
    },
    {
      key: 'services',
      label: t('scoping.readiness.services.label', 'Business services defined'),
      ready: svc.total > 0,
      value: inPart(
        s,
        t('scoping.readiness.serviceCount', '{n, plural, one {# service} other {# services}}', {
          n: svc.total,
        }),
        t
      ),
      href: '/business-services',
      action:
        svc.total > 0 || s.scoped || !may.services
          ? t('scoping.readiness.action.open', 'Open')
          : t('scoping.readiness.action.define', 'Define'),
      module: 'business_services',
    },
    {
      key: 'service_assets',
      label: t('scoping.readiness.serviceAssets.label', 'Services linked to their assets'),
      ready: svc.total > 0 && svc.with_assets >= svc.total,
      value: inPart(s, of(svc.with_assets, svc.total), t),
      href: '/business-services',
      action: may.services
        ? t('scoping.readiness.action.link', 'Link')
        : t('scoping.readiness.action.open', 'Open'),
      module: 'business_services',
    },
    {
      key: 'business_units',
      label: t('scoping.readiness.businessUnits.label', 'Assets mapped to a business unit'),
      ready: assets.total > 0 && assets.in_business_unit >= assets.total,
      value: inPart(s, of(assets.in_business_unit, assets.total), t),
      href: s.business_units.total > 0 ? '/assets' : '/business-units',
      action:
        !may.assets || (s.scoped && s.business_units.total === 0)
          ? t('scoping.readiness.action.open', 'Open')
          : s.business_units.total > 0
            ? t('scoping.readiness.action.map', 'Map')
            : t('scoping.readiness.action.createUnits', 'Create units'),
      module: 'business_units',
    },
    {
      key: 'boundary',
      label: t(
        'scoping.readiness.boundary.label',
        'Boundary in effect (scope entries and exclusions)'
      ),
      ready: s.boundary.targets > 0,
      value: [
        t(
          'scoping.readiness.boundary.entries',
          '{n, plural, one {# entry} other {# entries}} in effect',
          { n: s.boundary.targets }
        ),
        t(
          'scoping.readiness.boundary.exclusions',
          '{n, plural, one {# exclusion} other {# exclusions}}',
          { n: s.boundary.exclusions }
        ),
        ...(s.boundary.targets_waiting > 0
          ? [
              t('scoping.readiness.boundary.waiting', '{n} waiting for approval', {
                n: s.boundary.targets_waiting,
              }),
            ]
          : []),
      ].join(SEP),
      href: '/scope',
      action: t('scoping.readiness.action.open', 'Open'),
      module: 'scope_config',
    },
    {
      key: 'attacker_profiles',
      label: t('scoping.readiness.profiles.label', 'Attacker profiles chosen for the cycle'),
      ready: !!cycle && cycle.attacker_profiles > 0,
      value: cycle
        ? t('scoping.readiness.profileCount', '{n, plural, one {# profile} other {# profiles}}', {
            n: cycle.attacker_profiles,
          })
        : noCycle,
      href: cycle ? `/cycles/${cycle.id}?tab=profiles` : '/cycles',
      action: t('scoping.readiness.action.choose', 'Choose'),
      module: 'ctem_cycles',
    },
    {
      key: 'threat_models',
      label: t('scoping.readiness.threatModels.label', 'Threat model for each crown jewel'),
      ready: cj.total > 0 && tm.crown_jewels_covered >= cj.total,
      value: inPart(s, of(tm.crown_jewels_covered, cj.total), t),
      href: '/threat-model',
      action: may.assets
        ? t('scoping.readiness.action.generate', 'Generate')
        : t('scoping.readiness.action.open', 'Open'),
      module: 'threat_model',
    },
  ]
}

/** Rows the tenant can act on: a row about a module that is off is left out. */
export function visibleReadiness(
  rows: ReadinessRow[],
  moduleOn: (module: string) => boolean
): ReadinessRow[] {
  return rows.filter((r) => !r.module || moduleOn(r.module))
}

export function readinessScore(rows: ReadinessRow[]): { ready: number; total: number } {
  return { ready: rows.filter((r) => r.ready).length, total: rows.length }
}

export interface ScopingNextStep {
  key: string
  title: string
  why: string
  /** Absent when everything is set up: the card is then plain text. */
  action?: { label: string; href: string }
}

/**
 * The one next step on the Scoping overview, by fixed ranked rules (no AI):
 * the first rule that applies wins, so the same summary always gives the
 * same step. A rule about a module that is off is skipped; starting a cycle
 * needs the permission to create one. A step the reader may not do is never
 * offered, and a reader limited to part of the organization is never told to
 * mark a crown jewel because their part has none. Nothing here blocks a scan.
 */
export function nextStep(
  s: ScopingSummary,
  t: Translate,
  moduleOn: (module: string) => boolean,
  canStartCycle: boolean,
  may: ScopingMay = MAY_ALL
): ScopingNextStep {
  const cj = s.crown_jewels
  const svc = s.business_services
  const cycle = s.active_cycle
  // True when a rule applies but the reader cannot act on it.
  let passedOver = false
  const offer = (allowed: boolean) => {
    if (!allowed) passedOver = true
    return allowed
  }
  if (moduleOn('scope_config') && s.boundary.targets === 0 && offer(may.scope)) {
    return {
      key: 'scope',
      title: t('scoping.next.scope.title', 'Add what you own'),
      why: t(
        'scoping.next.scope.why',
        'Add the domains and addresses you own, so scans test them fully.'
      ),
      action: { label: t('scoping.next.scope.action', 'Add'), href: '/scope' },
    }
  }
  if (cj.total === 0 && !s.scoped && offer(may.assets)) {
    return {
      key: 'crown_jewels',
      title: t('scoping.next.crownJewels.title', 'Mark what matters most'),
      why: t(
        'scoping.next.crownJewels.why',
        'Findings on a crown jewel get a higher priority and show first.'
      ),
      action: { label: t('scoping.next.crownJewels.action', 'Mark'), href: '/crown-jewels' },
    }
  }
  if (moduleOn('ctem_cycles') && cycle?.status !== 'active') {
    if (cycle && offer(canStartCycle)) {
      return {
        key: 'cycle',
        title: t('scoping.next.cycleOpen.title', 'Start {name}', { name: cycle.name }),
        why: t('scoping.next.cycle.why', 'A cycle has a goal and shows progress on its scope.'),
        action: { label: t('scoping.next.open', 'Open'), href: `/cycles/${cycle.id}` },
      }
    }
    if (!cycle && offer(canStartCycle)) {
      return {
        key: 'cycle',
        title: t('scoping.next.cycle.title', 'Start a cycle'),
        why: t('scoping.next.cycle.why', 'A cycle has a goal and shows progress on its scope.'),
        action: { label: t('scoping.next.cycle.action', 'Start'), href: '/cycles?new=1' },
      }
    }
  }
  if (moduleOn('business_services') && svc.total > svc.with_assets && offer(may.services)) {
    const n = svc.total - svc.with_assets
    return {
      key: 'service_assets',
      title: t(
        'scoping.next.services.title',
        '{n, plural, one {Link assets to # service} other {Link assets to # services}}',
        { n }
      ),
      why: t('scoping.next.services.why', 'A service raises priority only on its linked assets.'),
      action: { label: t('scoping.next.services.action', 'Link'), href: '/business-services' },
    }
  }
  if (
    moduleOn('threat_model') &&
    s.threat_models.crown_jewels_covered < cj.total &&
    offer(may.assets)
  ) {
    const n = cj.total - s.threat_models.crown_jewels_covered
    return {
      key: 'threats',
      title: t(
        'scoping.next.threats.title',
        '{n, plural, one {Check threats for # crown jewel} other {Check threats for # crown jewels}}',
        { n }
      ),
      why: t(
        'scoping.next.threats.why',
        'An open threat path raises the priority of its findings.'
      ),
      action: { label: t('scoping.next.threats.action', 'Check'), href: '/threat-model' },
    }
  }
  if (cj.with_owner < cj.total && offer(may.owners)) {
    const n = cj.total - cj.with_owner
    return {
      key: 'owners',
      title: t(
        'scoping.next.owners.title',
        '{n, plural, one {Give # crown jewel an owner} other {Give # crown jewels an owner}}',
        { n }
      ),
      why: t('scoping.next.owners.why', 'The owner is who fixes its findings.'),
      action: {
        label: t('scoping.next.owners.action', 'Assign'),
        href: '/assets?is_crown_jewel=true&has_owner=false',
      },
    }
  }
  // Nothing to offer is not the same as set up.
  const partial = !!s.scoped || passedOver
  return {
    key: 'done',
    title: partial
      ? t('scoping.next.nothing.title', 'Nothing needs you')
      : t('scoping.next.done.title', 'Scoping is set up'),
    why: s.scoped
      ? t('scoping.next.nothing.why', 'The figures here cover your part of the organization.')
      : t('scoping.next.done.why', 'Follow the cycle to see what it fixes.'),
    action:
      cycle && moduleOn('ctem_cycles')
        ? { label: t('scoping.next.open', 'Open'), href: `/cycles/${cycle.id}` }
        : undefined,
  }
}

/**
 * One figure per Scoping page, each opening its page. Counts from the live
 * summary until precomputed change figures replace them.
 */
export function scopingTiles(
  s: ScopingSummary,
  t: Translate,
  locale: string,
  moduleOn: (module: string) => boolean
): MetricStripItem[] {
  const tiles: MetricStripItem[] = [
    {
      key: 'business_context',
      label: t('scoping.tile.crownJewels', 'Crown jewels'),
      value: s.crown_jewels.total,
      hint: moduleOn('business_services')
        ? inPart(
            s,
            t('scoping.tile.services', '{n, plural, one {# service} other {# services}}', {
              n: s.business_services.total,
            }),
            t
          )
        : s.scoped
          ? t('scoping.part.hint', 'in your part')
          : undefined,
      href: '/crown-jewels',
    },
  ]
  if (moduleOn('scope_config')) {
    tiles.push({
      key: 'scope',
      label: t('scoping.tile.scope', 'In scope'),
      value: s.boundary.targets,
      hint:
        s.boundary.targets_waiting > 0
          ? t('scoping.tile.waiting', '{n} waiting', { n: s.boundary.targets_waiting })
          : undefined,
      href: '/scope',
    })
  }
  if (moduleOn('ctem_cycles')) {
    const c = s.active_cycle
    tiles.push({
      key: 'cycle',
      label: c ? c.name : t('scoping.tile.cycle', 'Cycle'),
      value: c
        ? c.status === 'planning'
          ? t(`scoping.cycleStatus.${c.status}`, c.status)
          : c.scope_assets
        : t('scoping.tile.noCycle', 'None'),
      hint: c
        ? c.status === 'planning'
          ? undefined
          : t('scoping.tile.assetsIn', 'assets in cycle')
        : undefined,
      detail: c ? cycleTimeline(c, t, locale).value : undefined,
      href: c ? `/cycles/${c.id}` : '/cycles',
    })
  }
  if (moduleOn('threat_model')) {
    tiles.push({
      key: 'threat_model',
      label: t('scoping.tile.threats', 'Crown jewels with a threat model'),
      value: t('scoping.readiness.ofTotal', '{n} of {total}', {
        n: s.threat_models.crown_jewels_covered,
        total: s.crown_jewels.total,
      }),
      hint: s.scoped ? t('scoping.part.hint', 'in your part') : undefined,
      href: '/threat-model',
    })
  }
  return tiles
}
