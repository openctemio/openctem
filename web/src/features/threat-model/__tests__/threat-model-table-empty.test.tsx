import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { ThreatModelTable } from '../components/threat-model-table'
import type { ThreatFilters } from '../types'

const ALL: ThreatFilters = { status: 'all', tactic: 'all', attacker: 'all', technique: 'all' }

function table(filters: ThreatFilters) {
  render(
    <ThreatModelTable
      threats={[]}
      filters={filters}
      onFiltersChange={vi.fn()}
      profileMap={new Map()}
      nameFor={() => ''}
    />
  )
}

describe('a threat model with no threats', () => {
  it('says the model has none yet when no filter is set, not "clear the filters"', () => {
    table(ALL)
    expect(screen.getByText('No threats in this model yet')).toBeInTheDocument()
    expect(
      screen.getByText('Refresh the model once attack paths and attacker profiles are available.')
    ).toBeInTheDocument()
    expect(screen.queryByText('No threats match these filters')).toBeNull()
    expect(screen.queryByRole('button', { name: 'Clear filters' })).toBeNull()
  })

  it('keeps the filter sentence, with Clear filters, when a filter hides everything', () => {
    table({ ...ALL, status: 'mitigated' } as ThreatFilters)
    expect(screen.getByText('No threats match these filters')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Clear filters' })).toBeInTheDocument()
  })
})
