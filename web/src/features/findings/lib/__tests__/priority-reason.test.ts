import { describe, expect, it } from 'vitest'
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
