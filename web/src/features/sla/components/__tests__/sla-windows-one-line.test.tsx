/**
 * In a table row (one line) a policy's windows are the priority-class row,
 * then the severity windows folded into "+N", listed whole in its popover
 * (layout matrix: SLA policies' rows were two lines each).
 */
import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { SlaWindows, type SlaWindowValues } from '../sla-windows'

const policy: SlaWindowValues = {
  p0_days: 2,
  p1_days: 7,
  p2_days: 30,
  p3_days: 90,
  critical_days: 7,
  high_days: 30,
  medium_days: 60,
  low_days: 90,
  info_days: 180,
  kev_cap_days: 14,
  warning_threshold_pct: 75,
  escalation_enabled: false,
}

describe('SlaWindows one line', () => {
  it('shows the priority windows and folds the severity windows into "+N"', () => {
    render(<SlaWindows policy={policy} oneLine />)
    expect(screen.getByText('P0')).toBeInTheDocument()
    expect(screen.queryByLabelText('Severity windows')).toBeNull()
    const more = screen.getByRole('button', { name: /5 more Severity windows/ })
    expect(more).toHaveTextContent('+5')
    expect(more.getAttribute('aria-label')).toMatch(/Critical 7d/)
  })

  it('keeps both rows outside a table', () => {
    render(<SlaWindows policy={policy} />)
    expect(screen.getByLabelText('Severity windows')).toBeInTheDocument()
  })
})
