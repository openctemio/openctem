/**
 * On a phone both rows of the windows wrap. Every line has the same distance
 * to the next one, also where the priority row ends and the severity row
 * begins.
 */
import { describe, it, expect } from 'vitest'
import { render } from '@testing-library/react'
import { SlaWindows } from '../sla-windows'

const policy = {
  p0_days: 2,
  p1_days: 5,
  p2_days: 15,
  p3_days: 30,
  critical_days: 2,
  high_days: 15,
  medium_days: 30,
  low_days: 60,
  info_days: 0,
  kev_cap_days: 14,
  warning_threshold_pct: 80,
  escalation_enabled: true,
}

/** The vertical gap a class list sets ("gap-y-2" or "gap-2"). */
const lineGap = (el: Element) =>
  /(?:^|\s)gap-y-(\S+)/.exec(el.className)?.[1] ?? /(?:^|\s)gap-(\d\S*)/.exec(el.className)?.[1]

describe('SlaWindows', () => {
  it('keeps one distance between all its lines', () => {
    const { container } = render(<SlaWindows policy={policy} />)
    const box = container.firstElementChild as Element
    const rows = Array.from(box.children)
    expect(rows).toHaveLength(2)
    expect(lineGap(box)).toBeTruthy()
    for (const row of rows) expect(lineGap(row)).toBe(lineGap(box))
  })
})
