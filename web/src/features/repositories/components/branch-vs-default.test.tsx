import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'

import { BranchVsDefault } from './branch-vs-default'

const REASONS: Record<string, string> = {
  partial: 'Its last scan covered only a part',
  upload_refused: 'Some results of its last scan were not stored',
  never_scanned: 'Never scanned',
  not_judged: 'Its last scan has no result yet',
  different_tools: 'Scanned with other tools',
  default_not_scanned: 'No scan of the default branch',
  default_incomplete: 'Some results of the default branch were not stored',
  default_not_judged: 'The default branch has no result yet',
  something_new: 'Reason not known',
}

describe('BranchVsDefault', () => {
  it.each(Object.entries(REASONS))('says why there is no figure: %s', (reason, text) => {
    const { container } = render(
      <BranchVsDefault total={65} defaultTotal={102} comparable={false} reason={reason} />
    )
    expect(screen.getByText('Not comparable')).toBeInTheDocument()
    expect(screen.getByText(text)).toBeInTheDocument()
    expect(container.textContent).not.toContain('37')
    expect(container.querySelector('.text-success')).toBeNull()
  })

  it('shows no figure when the server does not say that both can be compared', () => {
    const { container } = render(<BranchVsDefault total={65} defaultTotal={102} />)
    expect(container.textContent).toBe('—')
  })

  it.each([
    [104, '+2'],
    [65, '-37'],
    [102, 'same'],
  ])('compares %i findings with 102: %s', (total, text) => {
    const { container } = render(<BranchVsDefault total={total} defaultTotal={102} comparable />)
    expect(container.textContent).toBe(text)
  })
})
