import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import type { LegalSettingsResponse } from '@/lib/api/generated'
import { saveLegalSettings } from '../api/use-legal-settings'
import { LegalSettingsForm } from '../components/legal-settings-form'

vi.mock('../api/use-legal-settings', async (orig) => ({
  ...(await orig<typeof import('../api/use-legal-settings')>()),
  saveLegalSettings: vi.fn(),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const EMPTY: LegalSettingsResponse = { pages_enabled: false, version: 3 }

async function openConfirm(user: ReturnType<typeof userEvent.setup>) {
  await user.click(screen.getByRole('button', { name: 'Save changes' }))
  return screen.findByRole('alertdialog')
}

/**
 * The built-in legal pages print "[...: to be confirmed]" for the four values
 * only the operator can give. The save confirm names the ones still empty, so
 * nobody publishes those marks without having seen the list.
 */
describe('LegalSettingsForm: empty fields in the save confirm', () => {
  beforeEach(() => vi.clearAllMocks())

  it('turning the pages on with empty fields lists them, and the administrator can still confirm', async () => {
    const user = userEvent.setup()
    vi.mocked(saveLegalSettings).mockResolvedValue({ ...EMPTY, pages_enabled: true })
    render(<LegalSettingsForm settings={EMPTY} canEdit onSaved={vi.fn()} />)

    await user.click(screen.getByRole('switch', { name: /serve the built-in legal pages/i }))
    await user.type(screen.getByLabelText('Postal address'), '1 Example Street')
    const dialog = await openConfirm(user)

    const list = within(dialog).getByTestId('legal-empty-fields')
    expect(
      within(list)
        .getAllByRole('listitem')
        .map((li) => li.textContent)
    ).toEqual(['Legal name of the operator', 'Governing law', 'Effective date'])
    expect(within(list).getByText(/to be confirmed/i)).toBeInTheDocument()

    await user.type(within(dialog).getByRole('textbox'), '123456')
    await user.click(within(dialog).getByRole('button', { name: 'Confirm' }))
    expect(saveLegalSettings).toHaveBeenCalledWith(
      expect.objectContaining({ pages_enabled: true, organization_name: '', version: 3 })
    )
  })

  it('says nothing when every marked field is filled', async () => {
    const user = userEvent.setup()
    render(
      <LegalSettingsForm
        settings={{
          ...EMPTY,
          organization_name: 'Example Ltd',
          address: '1 Example Street',
          jurisdiction: 'Example law',
          effective_date: '1 January 2027',
        }}
        canEdit
        onSaved={vi.fn()}
      />
    )
    await user.click(screen.getByRole('switch', { name: /serve the built-in legal pages/i }))
    const dialog = await openConfirm(user)
    expect(within(dialog).queryByTestId('legal-empty-fields')).toBeNull()
  })

  it('says nothing while the built-in pages stay off', async () => {
    const user = userEvent.setup()
    render(<LegalSettingsForm settings={EMPTY} canEdit onSaved={vi.fn()} />)
    await user.type(screen.getByLabelText('Postal address'), '1 Example Street')
    const dialog = await openConfirm(user)
    expect(within(dialog).queryByTestId('legal-empty-fields')).toBeNull()
  })
})
