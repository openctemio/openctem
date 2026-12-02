import { describe, expect, it } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import { PathFindingsList } from '../components/path-findings-list'

describe('PathFindingsList', () => {
  it('shows two checks of the same thing at one path as one item that names the other check', () => {
    render(
      <PathFindingsList
        label="Findings at this path"
        total={1}
        findings={[
          {
            id: 'f1',
            title: 'robots.txt file',
            severity: 'low',
            status: 'new',
            path: '/robots.txt',
            also_found_by: ['robots.txt endpoint prober'],
          },
        ]}
      />
    )
    const list = screen.getByRole('list', { name: 'Findings at this path' })
    const items = within(list).getAllByRole('listitem')
    expect(items).toHaveLength(1)
    expect(within(items[0]).getByText('robots.txt file')).toBeInTheDocument()
    expect(within(items[0]).getByTestId('also-found-by')).toHaveTextContent(
      'Also found by: robots.txt endpoint prober'
    )
  })

  it('adds no line for a finding found by one check', () => {
    render(
      <PathFindingsList
        label="Findings"
        total={1}
        findings={[
          { id: 'f2', title: 'Exposed file', severity: 'high', status: 'new', path: '/.env' },
        ]}
      />
    )
    expect(screen.queryByTestId('also-found-by')).toBeNull()
  })
})
