import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'

import { BusinessUnitField } from '../business-unit-field'

let allowed = true
vi.mock('@/lib/permissions', async (original) => ({
  ...(await original<typeof import('@/lib/permissions')>()),
  useHasPermission: (permission: string) => allowed && permission === 'ctem:priority_rules:write',
}))
vi.mock('@/features/business-units/api/use-business-units', () => ({
  useBusinessUnitNames: () => ({
    data: { data: [{ name: 'Retail' }] },
    isLoading: false,
    error: null,
  }),
}))

describe('the business unit of a group', () => {
  beforeEach(() => {
    allowed = true
  })

  it('is chosen or typed by a person who may change priority rules', () => {
    const onChange = vi.fn()
    render(<BusinessUnitField id="bu" value="" onChange={onChange} />)
    fireEvent.click(screen.getByText('Retail'))
    expect(onChange).toHaveBeenCalledWith('Retail')
    expect(screen.queryByText(/You need the permission to manage priority rules/)).toBeNull()
  })

  it('is only shown to anybody else, with the reason', () => {
    allowed = false
    render(<BusinessUnitField id="bu" value="Retail" onChange={vi.fn()} />)
    const field = screen.getByRole('textbox')
    expect(field).toHaveValue('Retail')
    expect(field).toHaveAttribute('readonly')
    expect(field).toHaveAccessibleDescription(/You need the permission to manage priority rules/)
  })
})
