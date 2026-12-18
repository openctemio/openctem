/**
 * Refused CI jobs grouped by what refused them. A pipeline that keeps
 * running on a branch no rule admits is refused on every push: shown one
 * card per job, the same repository, ref, rule and fix filled the list. One
 * group per repository, ref, event, provider, pipeline file and rule set,
 * with how many jobs it holds and when the last one came.
 */

import type { CITokenRefusal } from '../types'
import { causesApplied, type FixRules } from './connect'

export interface RefusalGroup {
  key: string
  /** The newest refusal of the group: its fields and fixes stand for all. */
  refusal: CITokenRefusal
  count: number
  /** When the newest job of the group was refused. */
  lastAt?: string
  /** When the oldest job of the group was refused. */
  firstAt?: string
}

/**
 * Whether the current rules admit a refused job. The server judges every
 * refusal again with the configurations as they are now (display only); a
 * job it cannot judge again stays refused.
 */
export function allowedNow(r: CITokenRefusal): boolean {
  return r.now?.state === 'admitted'
}

/**
 * The refusal as the current rules see it: when they still refuse it for
 * another cause than the recorded one, that cause and its fix are shown.
 */
export function currentRefusal(r: CITokenRefusal): CITokenRefusal {
  const now = r.now
  if (now?.state === 'refused' && now.reasons?.length) return { ...r, reasons: now.reasons }
  return r
}

/**
 * The refusal codes the trust rules decide (the server's rejudgeable set):
 * a rule change can remove them. Any other code (a replay, missing claims,
 * no configuration at all) is a problem the rules do not decide.
 */
export const RULE_REFUSAL_CODES: readonly string[] = [
  'owner_not_allowed',
  'repository_not_allowed',
  'ref_not_allowed',
  'ref_not_protected',
  'environment_not_allowed',
  'event_not_allowed',
  'fork_pull_request',
  'workflow_not_allowed',
  'organization_mismatch',
  'repository_pending_approval',
]

/**
 * Where a refused job stands now:
 * - allowed: the server judged it again and the current rules admit it;
 * - appliedSince: the server could not judge it again (an old record), but
 *   the rules a fix would edit already remove each recorded cause;
 * - unknown: the server could not judge it again and its causes are rules
 *   (an old record that lacks a value the rules read);
 * - refused: still refused, or refused for a cause the rules do not decide.
 */
export type RefusalStanding = 'allowed' | 'appliedSince' | 'unknown' | 'refused'

export function refusalStanding(r: CITokenRefusal, rules?: FixRules): RefusalStanding {
  const state = r.now?.state
  if (state === 'admitted') return 'allowed'
  if (state === 'refused') return 'refused'
  // No judgement at all (a server before judging again): as recorded.
  if (state !== 'unknown') return 'refused'
  if (rules && causesApplied(r, rules)) return 'appliedSince'
  const reasons = r.reasons ?? []
  if (reasons.length > 0 && reasons.every((c) => RULE_REFUSAL_CODES.includes(c))) return 'unknown'
  return 'refused'
}

/**
 * Refused jobs split by where they stand now: still refused, admitted by
 * the current rules (or their causes applied since), and those that cannot
 * be judged again. `rules` are the rules the fixes edit, when known.
 */
export function splitRefusals(
  list: CITokenRefusal[],
  rules?: FixRules | ((r: CITokenRefusal) => FixRules | undefined)
): {
  refused: CITokenRefusal[]
  allowed: CITokenRefusal[]
  unknown: CITokenRefusal[]
} {
  const refused: CITokenRefusal[] = []
  const allowed: CITokenRefusal[] = []
  const unknown: CITokenRefusal[] = []
  for (const r of list) {
    const s = refusalStanding(r, typeof rules === 'function' ? rules(r) : rules)
    ;(s === 'refused' ? refused : s === 'unknown' ? unknown : allowed).push(r)
  }
  return { refused, allowed, unknown }
}

/** Groups split into those whose last job came in the window and older ones. */
export function splitByAge(
  groups: RefusalGroup[],
  now: number,
  days: number
): { recent: RefusalGroup[]; older: RefusalGroup[] } {
  const since = now - days * 86_400_000
  const recent: RefusalGroup[] = []
  const older: RefusalGroup[] = []
  for (const g of groups) (g.lastAt && Date.parse(g.lastAt) >= since ? recent : older).push(g)
  return { recent, older }
}

/** How many groups a list shows before "Show more", and how many more each press adds. */
export const REFUSAL_GROUPS_PAGE = 5

function groupKey(raw: CITokenRefusal): string {
  const r = currentRefusal(raw)
  return JSON.stringify([
    refusalStanding(raw),
    raw.now?.state ?? '',
    raw.now?.config_id ?? '',
    raw.now?.value ?? '',
    r.provider ?? '',
    r.repository ?? '',
    r.ref ?? '',
    r.event ?? '',
    r.workflow_definition ?? '',
    [...(r.reasons ?? [])].sort(),
    // The message carries the pipeline file a workflow refusal names.
    (r.reasons ?? []).includes('workflow_not_allowed') ? (r.message ?? '') : '',
  ])
}

const time = (at?: string) => (at ? Date.parse(at) || 0 : 0)

/**
 * Groups identical refusals (same repository, ref, event, rule and what the
 * current rules say), newest group first; each group keeps its newest refusal.
 */
export function groupRefusals(list: CITokenRefusal[]): RefusalGroup[] {
  const groups = new Map<string, RefusalGroup>()
  for (const r of list) {
    const key = groupKey(r)
    const g = groups.get(key)
    if (!g) {
      groups.set(key, { key, refusal: r, count: 1, lastAt: r.at, firstAt: r.at })
      continue
    }
    g.count++
    if (time(r.at) > time(g.lastAt)) {
      g.refusal = r
      g.lastAt = r.at
    }
    if (r.at && (!g.firstAt || time(r.at) < time(g.firstAt))) g.firstAt = r.at
  }
  return [...groups.values()].sort((a, b) => time(b.lastAt) - time(a.lastAt))
}
