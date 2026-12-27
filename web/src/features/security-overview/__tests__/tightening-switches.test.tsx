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
      'Tightened: for every finding'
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

  it('recommends proof for critical findings only while a note is enough', () => {
    const proof = (state: string, tightened: boolean) => (
      <TighteningSwitches
        switches={[
          { id: 'findings.proof_to_close', group: 'findings', state, tightened, link: '/settings' },
          { id: 'findings.fp_level', group: 'findings', state: 'off', tightened: false, link: '/' },
        ]}
      />
    )
    const { rerender } = render(proof('none', false))
    expect(screen.getAllByText(/We recommend/)).toHaveLength(1)
    rerender(proof('every', true))
    expect(screen.queryByText(/We recommend/)).toBeNull()
    expect(screen.getByTestId('switch-state-findings.proof_to_close')).toHaveTextContent(
      'Tightened: for every finding'
    )
  })

  it('says when the platform sets the value, and offers no change', () => {
    render(
      <TighteningSwitches
        switches={[
          {
            id: 'scanning.scan_approval',
            group: 'scanning',
            state: 'strict',
            tightened: true,
            source: 'platform',
            link: '/settings/scanning/scan-approval',
          },
          {
            id: 'sensors.results_quarantine',
            group: 'sensors',
            state: 'default',
            tightened: false,
            link: '/sensors',
          },
        ]}
      />
    )
    expect(screen.getByTestId('switch-state-scanning.scan_approval')).toHaveTextContent(
      'Set by the platform: strict'
    )
    expect(screen.getByRole('link', { name: 'View: Scan approval' })).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Change: Scan approval' })).toBeNull()
    expect(screen.getByTestId('switch-state-sensors.results_quarantine')).not.toHaveTextContent(
      'default'
    )
  })

  it('renders nothing without switches', () => {
    const { container } = render(<TighteningSwitches switches={[]} />)
    expect(container).toBeEmptyDOMElement()
  })
})
