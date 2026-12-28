import { describe, expect, it } from 'vitest'
import { orderedOpenPoints } from '../trend-points'

describe('orderedOpenPoints', () => {
  const now = Date.parse('2026-12-06T12:00:00Z')

  it('orders the history oldest first', () => {
    const out = orderedOpenPoints(
      [
        { date: '2026-11-01', findings_open: 3 },
        { date: '2026-09-22', findings_open: 1 },
        { date: '2026-10-15', findings_open: 2 },
      ],
      now
    )
    expect(out.map((p) => p.date)).toEqual(['2026-09-22', '2026-10-15', '2026-11-01'])
  })

  it('drops points dated after today and dates it cannot read', () => {
    const out = orderedOpenPoints(
      [
        { date: '2026-12-31', findings_open: 9 },
        { date: 'not a date', findings_open: 8 },
        { date: '2026-12-01', findings_open: 1 },
      ],
      now
    )
    expect(out).toEqual([{ date: '2026-12-01', open: 1 }])
  })

  it('keeps the mark of the first day counted with the new rule', () => {
    const out = orderedOpenPoints(
      [
        { date: '2026-12-02', findings_open: 4, open_rule_changed: true },
        { date: '2026-12-01', findings_open: 7 },
      ],
      now
    )
    expect(out).toEqual([
      { date: '2026-12-01', open: 7 },
      { date: '2026-12-02', open: 4, ruleChanged: true },
    ])
  })
})
