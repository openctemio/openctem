import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { translate, type TranslateVars } from '@/lib/i18n'
import { vi as viDict } from '@/lib/i18n/dictionaries/vi'
import {
  priorityReasonFirst,
  priorityReasonText,
  prioritySources,
  raisedByCrownJewel,
} from '../priority-reason'

const tVi = (key: string, fallback?: string, vars?: TranslateVars) =>
  translate(viDict, key, fallback, vars, 'vi')

// The reasons ClassifyPriority writes (server/pkg/domain/vulnerability/priority.go).
const SERVER_REASONS = [
  'Informational finding — no remediation required',
  'In CISA KEV (known exploited) and reachable (from 3 entry points)',
  'In CISA KEV (known exploited) on crown jewel asset',
  'EPSS 62.0% (top 1.5%), reachable',
  'EPSS 62.0%, reachable, critical asset',
  'high severity, reachable',
  'In CISA KEV (known exploited); reachability unknown',
  'EPSS 12.0% (top 9%); reachability unknown',
  'EPSS 12.0% on a high asset; reachability unknown',
  'critical severity but not reachable from attacker perspective',
  'high severity; reachability unknown (no exposure or attack-path data for this asset)',
  'high severity; reachable on internal networks only, not from the internet',
  'Medium severity, reachable',
  'Low likelihood/impact',
  'medium severity; reachability unknown',
  'Reachable on internal networks only, not from the internet',
  'Not reachable from attacker perspective',
  'low severity — track and fix opportunistically',
  'Exploited in the wild (CISA SSVC) and reachable (from 1 entry points)',
  'Exploited in the wild (CISA SSVC) on crown jewel asset',
  'Exploited in the wild (CISA SSVC); reachability unknown',
  "Compliance check: priority from the benchmark level and the asset, never the scanner's severity",
]

// The notes the classifier adds after the base sentence (same file).
const SERVER_NOTES = [
  'floor applied: raised to P1 from P3, in CISA KEV (known exploited)',
  'floor applied: raised to P1 from P2, in CISA KEV and reproduced by validation',
  'floor applied: raised to P1 from P2, exploited in the wild (CISA SSVC) and reproduced by validation',
  'floor applied: raised to P1 from P2, exploited in the wild (CISA SSVC)',
  'floor applied: raised to P1 from P3, reproduced by validation (proven exploitable)',
  'raised to P1: public proof-of-concept exploit (CISA SSVC)',
  'capped at P2 until ownership is confirmed (was P1; asset attribution: needs_review)',
  'impact raised by CIA rating: integrity=moderate',
  'raised to P2: no assigned owner (unowned findings cannot be safely deprioritized)',
  'raised to P1 for business impact (sensitive-data exposure)',
  'raised to P1 for business impact (compliance impact)',
  'raised to P1 for business impact (high CIA impact: confidentiality=high)',
  'compensating control present, not applied: a known-exploited finding stays at P1 or above',
  'lowered one level to P2 (was P1): compensating control, 40% reduction',
]

// The notes EffectiveCriticality adds (server/pkg/domain/asset/business_criticality.go).
const CRITICALITY_NOTES = [
  "criticality raised to critical by business unit 'Payments'",
  "criticality raised to high by business service 'Checkout'",
  "criticality raised to critical: control plane of 'billing-db'",
]

describe('priorityReasonText', () => {
  it('words every classifier reason from the catalog in Vietnamese', () => {
    for (const reason of SERVER_REASONS) {
      const vi = priorityReasonText(reason, tVi)
      expect(vi, reason).not.toBe(priorityReasonText(reason))
      expect(vi, reason).not.toMatch(/findings\.priorityReason|severity|reachab/)
    }
    expect(priorityReasonText('Medium severity, reachable', tVi)).toBe(
      'Mức Trung bình, tiếp cận được.'
    )
  })

  it('words every classifier note from the catalog in Vietnamese', () => {
    for (const note of SERVER_NOTES) {
      const text = priorityReasonText(note, tVi)
      expect(text, note).not.toMatch(
        /findings\.priorityReason|raised|floor|exploit|lowered|control|impact|owner/i
      )
    }
    expect(priorityReasonText(SERVER_NOTES[0], tVi)).toBe(
      'Nâng từ P3 lên P1: đã bị khai thác thực tế (CISA KEV).'
    )
    expect(priorityReasonText(SERVER_NOTES[7])).toBe(
      "Impact raised by the asset's integrity rating (Medium)."
    )
  })

  it('has a sample above for every sentence the classifier writes', () => {
    const dir = join(process.cwd(), '..', 'server', 'pkg', 'domain', 'vulnerability')
    const go = ['priority.go', 'priority_compliance.go']
      .map((f) => readFileSync(join(dir, f), 'utf8'))
      .join('\n')
    const written = [
      ...go.matchAll(/Reason:\s*(?:fmt\.Sprintf\()?"([^"]+)"/g),
      ...go.matchAll(/Reason \+= (?:fmt\.Sprintf\()?" · ([^"]+)"/g),
      ...go.matchAll(/\breason :?= (?:fmt\.Sprintf\()?"([^"]+)"/g),
    ].map((m) => m[1])
    expect(written.length).toBeGreaterThan(20)
    const samples = [...SERVER_REASONS, ...SERVER_NOTES]
    const missing = written.filter((w) => {
      const shape = w
        .split(/%(?:\.\d+)?[sdf]|%%/)
        .map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
        .join('.*')
      return !samples.some((s) => new RegExp(`^${shape}$`, 'i').test(s))
    })
    expect(missing, 'add a sample here and its wording to priority-reason.ts').toEqual([])
  })

  it('names the rule that set the class', () => {
    expect(priorityReasonText('Rule: Internet-facing', tVi)).toBe(
      'Quy tắc ưu tiên: Internet-facing.'
    )
  })

  it('keeps the EPSS figures', () => {
    expect(priorityReasonText('EPSS 62.0% (top 1.5%), reachable')).toBe(
      'EPSS 62.0% (top 1.5%), reachable.'
    )
  })

  it('words each note and keeps one it does not know as written', () => {
    expect(
      priorityReasonText(
        'high severity, reachable · capped at P2 until ownership is confirmed (was P1; asset attribution: needs_review) · custom rule hit',
        tVi
      )
    ).toBe(
      'Mức Cao, tiếp cận được. Giữ ở P2 cho đến khi xác nhận tài sản là của bạn (trước là P1). Custom rule hit.'
    )
  })

  it('is empty without a reason', () => {
    expect(priorityReasonText(undefined)).toBe('')
    expect(priorityReasonText('  ')).toBe('')
  })

  it('words the raised-criticality notes and keeps the names', () => {
    for (const note of CRITICALITY_NOTES) {
      expect(priorityReasonText(note, tVi), note).not.toMatch(/raised|findings\.priorityReason/)
    }
    expect(priorityReasonText(`high severity, reachable · ${CRITICALITY_NOTES[0]}`)).toBe(
      'High severity, reachable. Criticality raised to Critical by the business unit Payments.'
    )
  })
})

describe('priorityReasonFirst', () => {
  it('is the first part of the reason, worded, without the notes', () => {
    expect(
      priorityReasonFirst(`high severity, reachable · ${CRITICALITY_NOTES[0]} · custom rule hit`)
    ).toBe('High severity, reachable')
  })

  it('is worded in the page language', () => {
    expect(priorityReasonFirst('Medium severity, reachable', tVi)).toBe(
      'Mức Trung bình, tiếp cận được'
    )
  })

  it('keeps a part this build does not know as written', () => {
    expect(priorityReasonFirst('custom rule hit · high severity, reachable')).toBe(
      'Custom rule hit'
    )
  })

  it('is empty without a reason', () => {
    expect(priorityReasonFirst(null)).toBe('')
    expect(priorityReasonFirst(' · ')).toBe('')
  })
})

describe('prioritySources', () => {
  it('names the business unit or service that raised the criticality', () => {
    expect(prioritySources(`high severity, reachable · ${CRITICALITY_NOTES[0]}`)).toEqual([
      { kind: 'unit', name: 'Payments' },
    ])
    expect(prioritySources(CRITICALITY_NOTES[1])).toEqual([{ kind: 'service', name: 'Checkout' }])
  })

  it('names nothing for a control plane or a plain reason', () => {
    expect(prioritySources(CRITICALITY_NOTES[2])).toEqual([])
    expect(prioritySources('high severity, reachable')).toEqual([])
    expect(prioritySources(undefined)).toEqual([])
  })
})

describe('raisedByCrownJewel', () => {
  it.each([
    ['In CISA KEV (known exploited) on crown jewel asset', true],
    ['Exploited in the wild (CISA SSVC) on crown jewel asset', true],
    [
      'In CISA KEV (known exploited) on crown jewel asset \u00b7 lowered one level to P1 (was P0): compensating control, 40% reduction',
      true,
    ],
    ['In CISA KEV (known exploited) and reachable (from 3 entry points)', false],
    ['critical severity, reachable', false],
    ["custom rule 'on crown jewel asset'", false],
    ['', false],
    [undefined, false],
  ])('%s: %s', (reason, want) => {
    expect(raisedByCrownJewel(reason)).toBe(want)
  })
})

describe('an asset that was reached from the internet', () => {
  it('is said in the language of the page, and the list keeps the first part', () => {
    const reason = 'high severity, reachable \u00b7 the asset was reached from the internet'
    expect(priorityReasonText(reason)).toBe(
      'High severity, reachable. The asset was reached from the internet.'
    )
    expect(priorityReasonText(reason, tVi)).toContain('Tài sản đã được truy cập từ internet.')
    expect(priorityReasonFirst(reason)).toBe('High severity, reachable')
  })
})

describe('a match by version only', () => {
  // The exact sentences of server/pkg/domain/vulnerability/potential_cap.go.
  it('is said in the language of the page', () => {
    const cap =
      'Version-based match below 80% confidence and not known exploited: capped at P2 until a scan or validation confirms it'
    expect(priorityReasonText(cap)).toBe(
      'Matched by version only, not confirmed yet: held at P2 until a scan confirms it.'
    )
    expect(priorityReasonText(cap, tVi)).toContain('Chỉ khớp theo phiên bản')
    const shared =
      "Version-based match on a host the provider's shared front end serves: attributed to the provider, shown as context"
    expect(priorityReasonText(shared, tVi)).toContain('nhà cung cấp')
  })
})
