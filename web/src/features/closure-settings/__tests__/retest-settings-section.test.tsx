import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const perms = vi.hoisted(() => ({ admin: true }))
vi.mock('@/lib/permissions', () => ({
  usePermissions: () => ({ isAdmin: () => perms.admin }),
}))
const client = vi.hoisted(() => ({ get: vi.fn(), put: vi.fn() }))
vi.mock('@/lib/api/client', () => ({ get: client.get, put: client.put }))
const toasts = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }))
vi.mock('sonner', () => ({ toast: toasts }))

import { SWRConfig } from 'swr'
import { RetestSettingsSection, parseBounded } from '../components/retest-settings-section'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

function renderSection() {
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
      <RetestSettingsSection />
    </SWRConfig>
  )
}

beforeEach(() => {
  perms.admin = true
  vi.clearAllMocks()
  client.get.mockResolvedValue({ auto_enabled: false })
  client.put.mockImplementation(async (_u: string, body: unknown) => body)
})

describe('parseBounded', () => {
  it('treats blank as the default and refuses out-of-range values', () => {
    const b = { min: 6, max: 168 }
    expect(parseBounded('', b)).toBe(0)
    expect(parseBounded('24', b)).toBe(24)
    expect(parseBounded('5', b)).toBeNull()
    expect(parseBounded('169', b)).toBeNull()
    expect(parseBounded('1.5', b)).toBeNull()
  })
})

describe('RetestSettingsSection', () => {
  it('is hidden and fetches nothing for a non-admin', () => {
    perms.admin = false
    const { container } = renderSection()
    expect(container).toBeEmptyDOMElement()
    expect(client.get).not.toHaveBeenCalled()
  })

  it('shows the defaults: off, closing confirmed fixes on', async () => {
    renderSection()
    expect(await screen.findByLabelText('Retest automatically')).not.toBeChecked()
    expect(screen.getByLabelText('Close confirmed fixes')).toBeChecked()
    expect(screen.getByLabelText('Every (hours)')).toHaveAttribute('placeholder', '24')
  })

  it('turns it on and saves the whole section', async () => {
    renderSection()
    await userEvent.click(await screen.findByLabelText('Retest automatically'))
    await userEvent.type(screen.getByLabelText('Every (hours)'), '12')
    await userEvent.click(screen.getByRole('button', { name: /^Save/ }))
    await waitFor(() =>
      expect(client.put).toHaveBeenCalledWith('/api/v1/organization/settings/retest', {
        auto_enabled: true,
        interval_hours: 12,
        daily_cap: 0,
        auto_resolve: true,
      })
    )
  })

  it('does not save an interval out of range', async () => {
    renderSection()
    await userEvent.click(await screen.findByLabelText('Retest automatically'))
    await userEvent.type(screen.getByLabelText('Every (hours)'), '2')
    expect(screen.getByText('Enter 6 to 168 hours, or leave blank for 24.')).toBeInTheDocument()
    const save = screen.queryByRole('button', { name: /^Save/ })
    if (save) {
      await userEvent.click(save)
    }
    expect(client.put).not.toHaveBeenCalled()
  })
})
