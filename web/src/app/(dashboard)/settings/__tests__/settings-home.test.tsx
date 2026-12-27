import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

const router = { replace: vi.fn(), push: vi.fn() }
let home: string | undefined
vi.mock('next/navigation', () => ({ useRouter: () => router }))
vi.mock('@/hooks/use-settings-nav', () => ({ useSettingsHome: () => home }))

import SettingsHomePage from '../page'

beforeEach(() => {
  vi.clearAllMocks()
  window.history.replaceState(null, '', '/settings')
})

describe('/settings', () => {
  it('replaces itself with the first settings page, so Back skips it', () => {
    home = '/settings/general'
    render(<SettingsHomePage />)
    expect(router.replace).toHaveBeenCalledExactlyOnceWith('/settings/general')
    expect(router.push).not.toHaveBeenCalled()
  })

  it('keeps the query and the hash', () => {
    home = '/settings/general'
    window.history.replaceState(null, '', '/settings?org=example#danger-zone')
    render(<SettingsHomePage />)
    expect(router.replace).toHaveBeenCalledWith('/settings/general?org=example#danger-zone')
  })

  it('shows no page of its own and waits until it knows where to go', () => {
    home = undefined
    render(<SettingsHomePage />)
    expect(router.replace).not.toHaveBeenCalled()
    expect(screen.getByRole('status')).toHaveClass('sr-only')
    expect(screen.queryByRole('heading')).toBeNull()
  })
})
