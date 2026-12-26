import { afterEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { SWRConfig } from 'swr'

const get = vi.fn()
const put = vi.fn()
vi.mock('@/lib/api/client', () => ({
  get: (...a: unknown[]) => get(...a),
  put: (...a: unknown[]) => put(...a),
}))

import { AssistantSettingsCard } from '../components/assistant-settings-card'

const STORED = {
  enabled: false,
  ceiling: 'internal',
  keep_prompts: false,
  retention_days: 30,
  hourly_limit: 30,
  daily_limit: 200,
}

// The select scrolls to its option; jsdom has no layout.
Element.prototype.scrollIntoView = vi.fn()

async function show(props: { canEdit?: boolean; ownProvider?: boolean } = {}) {
  get.mockResolvedValue(STORED)
  put.mockImplementation(async (_url: string, body: unknown) => body)
  render(
    <SWRConfig value={{ provider: () => new Map() }}>
      <AssistantSettingsCard
        canEdit={props.canEdit ?? true}
        ownProvider={props.ownProvider ?? false}
      />
    </SWRConfig>
  )
  return screen.findByRole('switch', { name: 'Members can ask' })
}

const save = () => screen.queryByRole('button', { name: /save/i })

describe('AssistantSettingsCard', () => {
  afterEach(() => vi.clearAllMocks())

  it('is off until an administrator turns it on, and saves every setting', async () => {
    const toggle = await show()
    expect(toggle.getAttribute('aria-checked')).toBe('false')
    fireEvent.click(toggle)
    fireEvent.change(screen.getByLabelText('Questions an hour'), { target: { value: '10' } })
    fireEvent.click(save()!)
    await waitFor(() =>
      expect(put).toHaveBeenCalledWith('/api/v1/organization/settings/ai/assistant', {
        ...STORED,
        enabled: true,
        hourly_limit: 10,
      })
    )
  })

  it('says that it is off, and for whom, while it is off', async () => {
    const toggle = await show()
    const words = 'Off: nobody can ask until it is turned on here.'
    expect(document.getElementById(toggle.getAttribute('aria-describedby')!)?.textContent).toBe(
      words
    )
    fireEvent.click(toggle)
    expect(screen.queryByText(words)).toBeNull()
  })

  it('does not save a value the API would refuse', async () => {
    await show()
    const days = screen.getByLabelText('Keep conversations (days)')
    fireEvent.change(days, { target: { value: '0' } })
    expect(days.getAttribute('aria-invalid')).toBe('true')
    expect(screen.getByRole('alert').textContent).toContain('days from 1 to 365')
    fireEvent.click(save()!)
    expect(put).not.toHaveBeenCalled()
  })

  it('is read only without the right to change it', async () => {
    const toggle = await show({ canEdit: false })
    expect(toggle.hasAttribute('disabled')).toBe(true)
    expect(save()).toBeNull()
  })

  it.each([
    [false, 'true'],
    [true, null],
  ])('offers restricted data only with the own provider (%s)', async (ownProvider, disabled) => {
    await show({ ownProvider })
    const ceiling = screen.getByRole('combobox', { name: 'Most sensitive data sent' })
    ceiling.focus()
    fireEvent.keyDown(ceiling, { key: 'Enter' })
    const option = await screen.findByRole('option', { name: 'Restricted' })
    expect(option.getAttribute('aria-disabled')).toBe(disabled)
  })
})
