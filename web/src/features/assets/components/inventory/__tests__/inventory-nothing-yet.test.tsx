import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

import type { DataReach } from '@/features/shared/hooks/use-scoped-empty'

const state: { reach: DataReach | undefined } = { reach: undefined }
vi.mock('@/features/shared/hooks/use-scoped-empty', async (orig) => ({
  ...(await orig<typeof import('@/features/shared/hooks/use-scoped-empty')>()),
  useDataReach: () => state.reach,
}))

import { InventoryNothingYet } from '../inventory-nothing-yet'

const add = <button type="button">Add asset</button>

describe('the asset list with nothing in it', () => {
  beforeEach(() => {
    state.reach = 'full'
  })

  it('offers the ways in to someone who sees the whole organization', () => {
    render(<InventoryNothingYet canWrite addButton={add} />)
    expect(screen.getByText('No assets in this organization yet')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Add asset' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Set up discovery' })).toBeInTheDocument()
  })

  it.each(['no_team', 'team'] as const)(
    'does not claim the organization is empty to someone with a narrower view (%s)',
    (reach) => {
      state.reach = reach
      render(<InventoryNothingYet canWrite addButton={add} />)
      expect(screen.queryByText('No assets in this organization yet')).toBeNull()
      expect(screen.getByText('You cannot see any assets yet')).toBeInTheDocument()
      expect(screen.getByText(/administrator/)).toBeInTheDocument()
      expect(screen.queryByRole('link', { name: 'Set up discovery' })).toBeNull()
      expect(screen.queryByRole('button', { name: 'Add asset' })).toBeNull()
    }
  )

  it('does not send a reader to a set-up they cannot do', () => {
    render(<InventoryNothingYet canWrite={false} />)
    expect(screen.queryByRole('link', { name: 'Set up discovery' })).toBeNull()
  })
})
