/**
 * The tightening switches: each switch with its state, tightened or
 * default, who last changed it, and a link to its page.
 */
import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'

import { TighteningSwitches } from '../components/tightening-switches'

describe('TighteningSwitches', () => {
  it('lists each switch with its state, the last change and the page to change it', () => {
    render(
      <TighteningSwitches
        switches={[
          {
            id: 'findings.fp_level',
            group: 'findings',
            state: 'all',
            tightened: true,
            changed_by: 'owner@example.com',
            changed_at: '2026-12-16T10:00:00Z',
            link: '/settings/approvals',
          },
          {
            id: 'scanning.scan_approval',
            group: 'scanning',
            state: 'off',
            tightened: false,
            link: '/settings/scanning/scan-approval',
          },
        ]}
      />
    )
    expect(screen.getByText('1 is tightened.', { exact: false })).toBeInTheDocument()
    expect(screen.getByTestId('switch-state-findings.fp_level')).toHaveTextContent(
      'Tightened: always'
    )
    expect(screen.getByTestId('switch-state-scanning.scan_approval')).toHaveTextContent(
      'Default: off'
    )
    expect(screen.getByText(/Last changed by owner@example.com/)).toBeInTheDocument()
    expect(screen.getByText('Never changed: the default applies.')).toBeInTheDocument()
    expect(
      screen.getByRole('link', { name: 'Change: False positives need a second person' })
    ).toHaveAttribute('href', '/settings/approvals')
  })

  it('renders nothing without switches', () => {
    const { container } = render(<TighteningSwitches switches={[]} />)
    expect(container).toBeEmptyDOMElement()
  })
})
