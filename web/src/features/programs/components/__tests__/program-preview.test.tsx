import { describe, expect, it } from 'vitest'
import { render, screen, within } from '@testing-library/react'

import { ProgramEntriesTable } from '../program-preview'

describe('ProgramEntriesTable', () => {
  it('says which entries wait because they overlap the own scope', () => {
    render(
      <ProgramEntriesTable
        entries={[
          {
            target_type: 'domain',
            pattern: '*.own.example.com',
            status: 'create',
            needs_full_access: true,
          },
          { target_type: 'domain', pattern: 'www.example.org', status: 'create' },
        ]}
      />
    )
    const rows = screen.getAllByRole('row')
    expect(
      within(rows[1]).getByText(
        "This overlaps your organization's own scope, somebody with access to all assets has to approve it."
      )
    ).toBeInTheDocument()
    expect(within(rows[2]).queryByText(/own scope/)).not.toBeInTheDocument()
  })
})
