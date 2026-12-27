import fs from 'node:fs'
import path from 'node:path'

import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'

import { seedSessionCache, WORK_EMAIL_NOTICE_KEY } from '@/context/bootstrap-session'

import { WorkEmailBanner } from '../components/work-email-banner'
import { WorkEmailSection } from '../components/work-email-section'

const api = vi.hoisted(() => ({ get: vi.fn(), put: vi.fn() }))
const who = vi.hoisted(() => ({ admin: true, write: true }))
vi.mock('@/lib/api/client', async (orig) => ({ ...(await orig<object>()), ...api }))
vi.mock('@/lib/permissions/hooks', () => ({
  usePermissions: () => ({ can: () => who.write, isAtLeast: () => who.admin }),
}))
vi.mock('@/context/bootstrap-provider', () => ({ useBootstrapPending: () => false }))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const show = (ui: React.ReactNode, cache: [string, unknown][] = []) =>
  render(
    <SWRConfig
      value={{
        provider: () =>
          new Map(cache.map(([k, data]) => [k, { data }] as [string, object])) as never,
        dedupingInterval: 0,
      }}
    >
      {ui}
    </SWRConfig>
  )
/** What the session bootstrap leaves in the cache for somebody who may decide. */
const DUE: [string, unknown][] = [[WORK_EMAIL_NOTICE_KEY, true]]
const URL = '/api/v1/organization/settings/work-email'

beforeEach(() => {
  api.get.mockReset().mockResolvedValue({ enabled: false, notice: true })
  api.put.mockReset().mockResolvedValue({ enabled: true, notice: false })
  who.admin = who.write = true
})

describe('personal email: the notice after an upgrade', () => {
  it('turns it on with its button and goes away', async () => {
    show(<WorkEmailBanner />, DUE)
    await userEvent.click(await screen.findByRole('button', { name: 'Turn on' }))
    expect(api.put).toHaveBeenCalledWith(URL, { enabled: true })
    await waitFor(() => expect(screen.queryByTestId('work-email-banner')).toBeNull())
  })

  it('is dismissed without turning anything on', async () => {
    api.put.mockResolvedValue({ enabled: false, notice: false })
    show(<WorkEmailBanner />, DUE)
    await userEvent.click(await screen.findByRole('button', { name: 'Not now' }))
    expect(api.put).toHaveBeenCalledWith(URL, { dismiss_notice: true })
    await waitFor(() => expect(screen.queryByTestId('work-email-banner')).toBeNull())
  })

  it.each([
    ['without a notice in the session', []],
    ['once decided', [[WORK_EMAIL_NOTICE_KEY, false]]],
  ])('is absent %s', (_, cache) => {
    show(<WorkEmailBanner />, cache as [string, unknown][])
    expect(screen.queryByTestId('work-email-banner')).toBeNull()
  })

  it('asks nothing: the session says so', async () => {
    show(<WorkEmailBanner />, DUE)
    expect(screen.getByTestId('work-email-banner')).toBeInTheDocument()
    await new Promise((r) => setTimeout(r, 20))
    expect(api.get).not.toHaveBeenCalled()
  })

  it('stays when saving fails', async () => {
    api.put.mockRejectedValue(new Error('no'))
    show(<WorkEmailBanner />, DUE)
    await userEvent.click(screen.getByRole('button', { name: 'Turn on' }))
    await waitFor(() => expect(api.put).toHaveBeenCalled())
    expect(screen.getByTestId('work-email-banner')).toBeInTheDocument()
  })

  it('goes away when the switch on the settings page decides', async () => {
    show(
      <>
        <WorkEmailBanner />
        <WorkEmailSection />
      </>,
      DUE
    )
    await userEvent.click(await screen.findByRole('switch', { name: 'Personal email' }))
    await waitFor(() => expect(screen.queryByTestId('work-email-banner')).toBeNull())
  })

  it('is seeded by the bootstrap, and only by an explicit yes', async () => {
    const read = async (d: object) => {
      await seedSessionCache(d)
      const { unmount } = render(<WorkEmailBanner />)
      const shown = screen.queryByTestId('work-email-banner') !== null
      unmount()
      return shown
    }
    expect(await read({ work_email_notice: true })).toBe(true)
    expect(await read({})).toBe(false)
  })
})

describe('personal email: the organization switch', () => {
  it('saves at once and shows the new state', async () => {
    show(<WorkEmailSection />)
    const sw = await screen.findByRole('switch', { name: 'Personal email' })
    expect(sw).not.toBeChecked()
    await userEvent.click(sw)
    expect(api.put).toHaveBeenCalledWith(URL, { enabled: true })
    await waitFor(() => expect(sw).toBeChecked())
  })

  it('stays as it was when saving fails', async () => {
    api.put.mockRejectedValue(new Error('no'))
    show(<WorkEmailSection />)
    const sw = await screen.findByRole('switch', { name: 'Personal email' })
    await userEvent.click(sw)
    await waitFor(() => expect(api.put).toHaveBeenCalled())
    expect(sw).not.toBeChecked()
  })

  it('is not asked for by someone who may not change it', async () => {
    who.admin = false
    show(<WorkEmailSection />)
    await new Promise((r) => setTimeout(r, 20))
    expect(api.get).not.toHaveBeenCalled()
  })
})

// The gate over every page is e2e/specs/16-request-budget.spec.ts
// (sessionOnlyFromBootstrap); this one fails without a browser.
describe('personal email: who asks for the setting', () => {
  const SRC = path.resolve(__dirname, '../../..')
  const files = (fs.readdirSync(SRC, { recursive: true }) as string[]).filter(
    (f) => /\.tsx?$/.test(f) && !f.includes('__tests__') && !f.includes('generated')
  )
  const using = (text: string) =>
    files.filter((f) => fs.readFileSync(path.join(SRC, f), 'utf8').includes(text)).sort()

  it('only the notification settings page', () => {
    expect(using('organization/settings/work-email')).toEqual([
      'features/work-email/api/use-work-email.ts',
    ])
    expect(using('useWorkEmail()')).toEqual([
      'features/work-email/api/use-work-email.ts',
      'features/work-email/components/work-email-section.tsx',
    ])
    expect(using('<WorkEmailSection')).toEqual([
      'app/(dashboard)/settings/integrations/notifications/page.tsx',
    ])
  })
})
