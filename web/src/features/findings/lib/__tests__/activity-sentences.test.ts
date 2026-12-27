/**
 * Every entry the server can write on a finding's timeline has a sentence, in
 * both languages, and no internal code is shown. The lists are read from the
 * server's own sources, so a new type or reason fails here until it has one.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { translate, type TranslateVars } from '@/lib/i18n'
import { en } from '@/lib/i18n/dictionaries/en'
import { vi as viDict } from '@/lib/i18n/dictionaries/vi'
import { mapActivity } from '../../api/use-finding-activities-api'
import { activityReasonText } from '../activity-reasons'
import { describeFindingEvent, toFindingActivityItems } from '../finding-activity-items'

const SERVER = resolve(process.cwd(), '../server')
const tEn = (k: string, f?: string, v?: TranslateVars) => translate(en, k, f, v, 'en')
const tVi = (k: string, f?: string, v?: TranslateVars) => translate(viDict, k, f, v, 'vi')

function goFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return goFiles(path)
    return name.endsWith('.go') && !name.endsWith('_test.go') ? [path] : []
  })
}
const sources = ['internal/app', 'internal/infra', 'internal/tools', 'pkg/domain']
  .flatMap((d) => goFiles(join(SERVER, d)))
  .map((p) => readFileSync(p, 'utf8'))
const all = sources.join('\n')

/** The types the database accepts (its constraint is the closed set). */
function activityTypes(): string[] {
  const out = new Set<string>()
  const dir = join(SERVER, 'migrations')
  for (const f of readdirSync(dir).filter((n) => n.endsWith('.up.sql'))) {
    const sql = readFileSync(join(dir, f), 'utf8')
    if (!sql.includes('chk_activity_type')) continue
    for (const m of sql.matchAll(/added (?:text\[\]|\w+\[\]) := ARRAY\[([^\]]+)\]/g)) {
      for (const v of m[1].matchAll(/'([a-z_]+)'/g)) out.add(v[1])
    }
    for (const m of sql.matchAll(/chk_activity_type\s+CHECK\s*\(([^;]*)/g)) {
      for (const v of m[1].split(/CONSTRAINT|actor_type/)[0].matchAll(/'([a-z_]+)'/g)) out.add(v[1])
    }
  }
  const go = readFileSync(join(SERVER, 'pkg/domain/vulnerability/finding_activity.go'), 'utf8')
  for (const m of go.matchAll(/ActivityType\s*=\s*"([a-z_]+)"/g)) out.add(m[1])
  return [...out]
}

/** Codes given by a name are looked up where the name is defined. */
function constant(name: string): string[] {
  const id = name.split('.').pop()!
  return [...all.matchAll(new RegExp(`\\b${id}\\s*(?:[A-Za-z]+\\s*)?=\\s*"([a-z_]+)"`, 'g'))].map(
    (m) => m[1]
  )
}

/** The reason codes written with a timeline entry. */
function reasons(): string[] {
  const out = new Set<string>()
  const add = (expr: string) => {
    const lit = /^"([a-z_]+)"$/.exec(expr)
    if (lit) out.add(lit[1])
    // A local variable (`reason`): its values are read below, in its own file.
    else if (/^[a-z]+$/.test(expr)) return
    else for (const v of constant(expr)) out.add(v)
  }
  for (const src of sources) {
    if (!/finding_activities|findingTransition\{|findingMergeCause\{|TransitionContext\{/.test(src))
      continue
    for (const m of src.matchAll(
      /(?:findingTransition|findingMergeCause|TransitionContext)\{[\s\S]{0,400}?\bReason:\s*("[a-z_]+"|[\w.]+)/g
    ))
      add(m[1])
    for (const m of src.matchAll(/'reason',\s*'([a-z_]+)'/g)) out.add(m[1])
    for (const m of src.matchAll(/\breason\s*:?=\s*"([a-z_]+)"/g)) out.add(m[1])
    for (const m of src.matchAll(/ReasonByReopenClass:[\s\S]{0,60}?\{([\s\S]*?)\n\s*\}/g))
      for (const v of m[1].matchAll(/:\s*"([a-z_]+)"/g)) out.add(v[1])
  }
  // Families written through a parameter: every value of the family counts.
  for (const re of [
    /CloseKind\s*=\s*"([a-z_]+)"/g,
    /LeftReason\s*=\s*"([a-z_]+)"/g,
    /Releases\[\w+\] = "([a-z_]+)"/g,
    /\bDecisionReview\w+\s*=\s*"([a-z_]+)"/g,
    /\bkept(?:Rules|Checks|Fewer)\w+\s*=\s*"([a-z_]+)"/g,
    /applyFixDecision\(ctx, tid, uid, \w+, "([a-z_]+)"/g,
    /personActionCtx\(ctx, "([a-z_]+)"/g,
    /Reason: "([a-z_]+_by_filter)"/g,
    /reason :?= "(assigned_to_\w+)"/g,
  ])
    for (const m of all.matchAll(re)) out.add(m[1])
  for (const f of readdirSync(join(SERVER, 'migrations')).filter((n) => n.endsWith('.up.sql'))) {
    const sql = readFileSync(join(SERVER, 'migrations', f), 'utf8')
    if (!sql.includes('INSERT INTO finding_activities')) continue
    for (const m of sql.matchAll(/'reason',\s*'([a-z_]+)'/g)) out.add(m[1])
    for (const m of sql.matchAll(/v_reason := CASE([\s\S]*?)END;/g))
      for (const v of m[1].matchAll(/(?:THEN|ELSE) '([a-z_]+)'/g)) out.add(v[1])
  }
  return [...out]
}

const entry = (activity_type: string, changes: Record<string, unknown> = {}) =>
  mapActivity({
    id: 'a1',
    finding_id: 'f1',
    activity_type,
    actor_type: 'system',
    changes,
    created_at: '2026-12-26T07:15:54Z',
  })

/** Comments are drawn as comments; an edit shows on the comment itself. */
const NOT_AN_EVENT = new Set(['comment_added', 'comment_updated', 'tracker_comment'])

describe('finding timeline', () => {
  const types = activityTypes()
  const codes = reasons()

  it('reads the server lists', () => {
    expect(types).toContain('sla_restarted')
    expect(types).toContain('location_changed')
    expect(types.length).toBeGreaterThan(40)
    for (const known of [
      'closure_proposal_confirmed',
      'regression_detected_again',
      'location_merge',
      'priority_raised',
      'version_changed',
      'rules_changed',
      'fix_rejected',
      'refingerprint',
      'vex_statement_withdrawn',
      'canonical_deleted',
    ])
      expect(codes).toContain(known)
  })

  it.each(types.filter((x) => !NOT_AN_EVENT.has(x)))('%s has a sentence', (type) => {
    const inEn = describeFindingEvent(entry(type), tEn)
    const inVi = describeFindingEvent(entry(type), tVi)
    expect(inEn, type).not.toBeNull()
    expect(inEn!.summary).not.toMatch(/_/)
    // The neutral sentence is for types of a newer server only.
    expect(inEn!.summary, type).not.toBe('changed this finding')
    if (type.includes('_')) expect(inEn!.summary).not.toBe(type.replace(/_/g, ' '))
    // Retest and evidence entries are still English only (retest-activity.ts).
    if (!/^(retest_|evidence_revealed)/.test(type)) expect(inVi!.summary).not.toBe(inEn!.summary)
  })

  it.each(codes)('reason %s has a sentence', (code) => {
    const inEn = activityReasonText(code, tEn)
    expect(inEn, code).toBeTruthy()
    expect(inEn).not.toBe(code)
    expect(activityReasonText(code, tVi)).not.toBe(inEn)
  })

  it('words the reported entries', () => {
    const detail = (type: string, reason: string) =>
      describeFindingEvent(entry(type, { reason }), tEn)!.detail
    expect(detail('resolved', 'closure_proposal_confirmed')).toBe('Closing was confirmed')
    expect(detail('auto_reopened', 'regression_detected_again')).toBe(
      'Found again after it was closed'
    )
    const restarted = describeFindingEvent(
      entry('sla_restarted', { reason: 'regression: fresh SLA deadline from the reopen' }),
      tEn
    )!
    expect(restarted.summary).toBe('The deadline starts again')
    expect(restarted.detail).toBe('Found again after it was closed')
  })

  it('names a file that was deleted from the finding', () => {
    const removed = entry('metadata_updated', { removed_file: 'proof.txt' })
    expect(describeFindingEvent(removed, tEn)!.summary).toBe('deleted the file proof.txt')
    expect(describeFindingEvent(removed, tVi)!.summary).toBe('đã xóa tệp proof.txt')
  })

  it('shows nothing for a code it does not know, and a person’s words as typed', () => {
    expect(describeFindingEvent(entry('resolved', { reason: 'brand_new_code' }), tEn)!.detail).toBe(
      undefined
    )
    expect(activityReasonText('Fixed in build 12', tEn)).toBe('Fixed in build 12')
  })

  it.each([
    ['English', tEn, 'changed this finding'],
    ['Vietnamese', tVi, 'đã thay đổi phát hiện này'],
  ])('keeps an entry of a type it does not know, in %s', (_, t, sentence) => {
    const items = toFindingActivityItems(
      [entry('brand_new_type', { reason: 'brand_new_code' })],
      [],
      { t }
    )
    expect(items).toHaveLength(1)
    expect(items[0]).toMatchObject({
      kind: 'event',
      at: '2026-12-26T07:15:54Z',
      summary: sentence,
    })
    expect(items[0].actor.name).toBeTruthy()
    expect(JSON.stringify(items)).not.toMatch(/brand.new/)
  })

  it.each(['retest_requested', 'retest_completed', 'evidence_revealed'])(
    'keeps a %s entry that has no text',
    (type) => {
      const bare = { ...entry(type), type: 'verified' as const, content: undefined }
      bare.metadata = { activityType: type }
      expect(toFindingActivityItems([bare], [], { t: tEn })).toHaveLength(1)
    }
  )
})
