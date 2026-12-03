import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const updateBranchStateSettings = vi.fn()
vi.mock('../api', async (orig) => ({
  ...(await orig<typeof import('../api')>()),
  updateBranchStateSettings: (...a: unknown[]) => updateBranchStateSettings(...a),
}))

import { parseStaleDays } from '../api'
import { BranchStatusForm } from '../components/branch-status-form'

beforeEach(() => updateBranchStateSettings.mockReset())

describe('parseStaleDays', () => {
  it('accepts whole days from 1 to 365 only', () => {
    expect(parseStaleDays('1')).toBe(1)
    expect(parseStaleDays('365')).toBe(365)
    for (const bad of ['', '0', '366', '-3', '1.5', 'abc', '10000']) {
      expect(parseStaleDays(bad)).toBeNull()
    }
  })
})

describe('BranchStatusForm', () => {
  it('loads the value and saves a changed one', async () => {
    updateBranchStateSettings.mockResolvedValue({ stale_after_days: 45 })
    const onSaved = vi.fn()
    render(
      <BranchStatusForm initial={{ stale_after_days: 30 }} formId="bs" canEdit onSaved={onSaved} />
    )
    const input = screen.getByLabelText('Days without a scan')
    expect(input).toHaveValue(30)
    await userEvent.clear(input)
    await userEvent.type(input, '45')
    ;(document.getElementById('bs') as HTMLFormElement).requestSubmit()
    await waitFor(() => expect(updateBranchStateSettings).toHaveBeenCalledWith(45))
    expect(onSaved).toHaveBeenCalledWith({ stale_after_days: 45 })
  })

  it('does not save a value out of range and says why', async () => {
    render(<BranchStatusForm initial={{ stale_after_days: 30 }} formId="bs2" canEdit />)
    const input = screen.getByLabelText('Days without a scan')
    await userEvent.clear(input)
    await userEvent.type(input, '400')
    expect(screen.getByRole('alert')).toHaveTextContent('Enter a whole number from 1 to 365.')
    ;(document.getElementById('bs2') as HTMLFormElement).requestSubmit()
    expect(updateBranchStateSettings).not.toHaveBeenCalled()
  })

  it('is read only without write permission', () => {
    render(<BranchStatusForm initial={{ stale_after_days: 30 }} formId="bs3" canEdit={false} />)
    expect(screen.getByLabelText('Days without a scan')).toBeDisabled()
  })
})
