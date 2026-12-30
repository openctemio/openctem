import { afterEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { SWRConfig, useSWRConfig } from 'swr'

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

async function show(
  props: { canEdit?: boolean; ownProvider?: boolean; stored?: Record<string, unknown> } = {}
) {
  get.mockResolvedValue({ ...STORED, ...props.stored })
  put.mockImplementation(async (_url: string, body: unknown) => body)
  render(
    <SWRConfig value={{ provider: () => new Map() }}>
      <Reader />
      <AssistantSettingsCard
        canEdit={props.canEdit ?? true}
        ownProvider={props.ownProvider ?? false}
      />
    </SWRConfig>
  )
  return screen.findByRole('switch', { name: 'Members can ask' })
}

/** Reads the settings again, as the page does when it gets the focus back. */
function Reader() {
  const { mutate } = useSWRConfig()
  return (
    <button onClick={() => void mutate('/api/v1/organization/settings/ai/assistant')}>
      Read again
    </button>
  )
}
const readAgain = () => fireEvent.click(screen.getByRole('button', { name: 'Read again' }))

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

  it('keeps a typed limit when another administrator saved, and follows the rest', async () => {
    const toggle = await show()
    const hourly = screen.getByLabelText('Questions an hour')
    fireEvent.change(hourly, { target: { value: '10' } })
    get.mockResolvedValue({ ...STORED, enabled: true, hourly_limit: 50, daily_limit: 90 })
    readAgain()
    await waitFor(() => expect(screen.getByLabelText('Questions a day')).toHaveValue(90))
    expect(hourly).toHaveValue(10)
    expect(toggle).toHaveAttribute('aria-checked', 'true')
    // What the other one turned on or off is not turned back by this save.
    fireEvent.click(save()!)
    await waitFor(() =>
      expect(put).toHaveBeenCalledWith(expect.any(String), {
        ...STORED,
        enabled: true,
        hourly_limit: 10,
        daily_limit: 90,
      })
    )
    await waitFor(() => expect(save()).toBeNull())
  })

  it('follows the server while nothing is typed, also after a value was typed back', async () => {
    await show()
    const hourly = screen.getByLabelText('Questions an hour')
    fireEvent.change(hourly, { target: { value: '10' } })
    fireEvent.change(hourly, { target: { value: '30' } })
    get.mockResolvedValue({ ...STORED, hourly_limit: 50 })
    readAgain()
    await waitFor(() => expect(hourly).toHaveValue(50))
    expect(save()).toBeNull()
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

  // The server decides: a platform AI marked as internal may get it too.
  it.each([
    [true, false],
    [false, true],
  ])('follows what the server offers (%s)', async (offered, needs) => {
    await show({ ownProvider: !offered, stored: { restricted_offered: offered } })
    expect(screen.queryByText(/platform AI marked as internal/) !== null).toBe(needs)
    const ceiling = screen.getByRole('combobox', { name: 'Most sensitive data sent' })
    ceiling.focus()
    fireEvent.keyDown(ceiling, { key: 'Enter' })
    const option = await screen.findByRole('option', { name: 'Restricted' })
    expect(option.getAttribute('aria-disabled')).toBe(needs ? 'true' : null)
  })

  it('says when restricted no longer counts, and only then', async () => {
    await show({ stored: { restricted_offered: true, restricted_ended: true } })
    expect(
      screen.getByText('Restricted is off: it has not been chosen for this AI connection.')
    ).toBeInTheDocument()
  })

  it('says nothing about an ended choice otherwise', async () => {
    await show({ stored: { restricted_offered: true } })
    expect(screen.queryByText(/is off: it has not been chosen/)).toBeNull()
  })
})
