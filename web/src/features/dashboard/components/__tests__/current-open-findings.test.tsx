import { describe, it, expect, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import { SWRConfig } from 'swr'
import { I18nProvider } from '@/context/i18n-provider'
import { CurrentOpenFindings } from '../current-open-findings'

const get = vi.fn()
vi.mock('@/lib/api/client', () => ({ get: (url: string) => get(url) }))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't1' } }) }))
vi.mock('@/lib/permissions', async (original) => ({
  ...(await original<object>()),
  usePermissions: () => ({ can: () => true }),
}))

const page = () =>
  render(
    <SWRConfig value={{ provider: () => new Map() }}>
      <I18nProvider locale="en">
        <CurrentOpenFindings />
      </I18nProvider>
    </SWRConfig>
  )

const open = {
  work: 0,
  informational: 0,
  held: 0,
  not_seen_lately: 0,
  out_of_scope: 0,
  overdue: 0,
  informational_overdue: 0,
  rule: 3,
}

describe('CurrentOpenFindings', () => {
  it('reads the open findings block alone, never the whole summary', async () => {
    get.mockResolvedValue({ open: { ...open, work: 11 }, never_found: false })
    page()
    expect(await screen.findByRole('link', { name: '11 open findings' })).toBeInTheDocument()
    expect(get.mock.calls).toEqual([['/api/v1/dashboard/executive-summary?only=open']])
  })

  it('says not measured when no finding was ever recorded', async () => {
    get.mockResolvedValue({ open, never_found: true })
    page()
    await waitFor(() => expect(screen.getByText('Not measured')).toBeInTheDocument())
  })
})
