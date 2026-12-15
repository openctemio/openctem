/**
 * Theme and language are one setting per person (UX-210): saved preferences
 * follow the person to a new browser, and the quick switches save to the
 * account instead of keeping a second, browser-only value.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { renderHook, act } from '@testing-library/react'

const setTheme = vi.fn()
let currentTheme = 'light'
vi.mock('next-themes', () => ({
  useTheme: () => ({ theme: currentTheme, setTheme }),
}))

let currentLocale = 'en'
vi.mock('@/context/i18n-provider', () => ({
  useTranslation: () => ({ locale: currentLocale, t: (k: string, f?: string) => f ?? k }),
}))

const selectLocale = vi.fn()
vi.mock('@/components/language-switcher', () => ({
  selectLocale: (l: string) => selectLocale(l),
}))

let profile: unknown
vi.mock('../../api/use-profile', () => ({
  useProfile: () => ({ profile }),
}))

const put = vi.fn().mockResolvedValue({})
vi.mock('@/lib/api/client', () => ({
  put: (...a: unknown[]) => put(...a),
}))

const cacheWrites: Array<[string, unknown]> = []
vi.mock('@/lib/swr-mutate', () => {
  const m = (key: string, value: unknown) => {
    cacheWrites.push([key, value])
    return Promise.resolve()
  }
  return { mutate: m, accountMutate: m }
})

import { useApplySavedPreferences } from '../use-apply-saved-preferences'
import { useSavedTheme } from '../use-saved-theme'
import { selectSavedLocale } from '../../lib/saved-preferences'

beforeEach(() => {
  vi.clearAllMocks()
  cacheWrites.length = 0
  sessionStorage.clear()
  currentTheme = 'light'
  currentLocale = 'en'
  profile = undefined
})

describe('saved preferences follow the person', () => {
  it('applies the saved theme and language on a new browser', () => {
    profile = { id: 'u1', preferences: { theme: 'dark', language: 'vi' } }
    renderHook(() => useApplySavedPreferences())
    expect(setTheme).toHaveBeenCalledWith('dark')
    expect(selectLocale).toHaveBeenCalledWith('vi')
  })

  it('changes nothing when the browser already matches or nothing is saved', () => {
    profile = { id: 'u1', preferences: { theme: 'light', language: 'en' } }
    renderHook(() => useApplySavedPreferences())
    profile = { id: 'u1' }
    renderHook(() => useApplySavedPreferences())
    expect(setTheme).not.toHaveBeenCalled()
    expect(selectLocale).not.toHaveBeenCalled()
  })

  it('never reloads twice for the same language (no loop)', () => {
    profile = { id: 'u1', preferences: { language: 'vi' } }
    renderHook(() => useApplySavedPreferences())
    renderHook(() => useApplySavedPreferences())
    expect(selectLocale).toHaveBeenCalledTimes(1)
  })

  it('ignores values the app does not know', () => {
    profile = { id: 'u1', preferences: { theme: 'neon', language: 'xx' } }
    renderHook(() => useApplySavedPreferences())
    expect(setTheme).not.toHaveBeenCalled()
    expect(selectLocale).not.toHaveBeenCalled()
  })
})

describe('quick switches save to the account', () => {
  it('a theme switch applies here and saves', async () => {
    const { result } = renderHook(() => useSavedTheme())
    act(() => result.current.setTheme('dark'))
    expect(setTheme).toHaveBeenCalledWith('dark')
    expect(put).toHaveBeenCalledWith(expect.stringContaining('preferences'), { theme: 'dark' })
  })

  // A shell mounted later in this page load must apply the new value, not the
  // profile the page loaded with.
  it('a saved switch updates the cached profile', async () => {
    put.mockResolvedValueOnce({ theme: 'dark', language: 'en' })
    const { result } = renderHook(() => useSavedTheme())
    act(() => result.current.setTheme('dark'))
    await vi.waitFor(() => expect(cacheWrites.length).toBeGreaterThan(0))
    const profileWrite = cacheWrites.find(([k]) => k.endsWith('/users/me'))
    expect(profileWrite).toBeDefined()
    const patch = profileWrite?.[1] as (p: unknown) => { preferences: { theme: string } }
    expect(
      patch({ id: 'u1', preferences: { theme: 'light', language: 'en' } }).preferences.theme
    ).toBe('dark')
  })

  it('a language switch saves, then opens the page in it (even if saving fails)', async () => {
    put.mockRejectedValueOnce(new Error('offline'))
    const select = vi.fn()
    selectSavedLocale('vi', select)
    await vi.waitFor(() => expect(select).toHaveBeenCalledWith('vi'))
    expect(put).toHaveBeenCalledWith(expect.stringContaining('preferences'), { language: 'vi' })
  })
})
