import { beforeEach, describe, expect, it, vi } from 'vitest'
import { renderHook } from '@testing-library/react'

const setTheme = vi.fn()
const put = vi.fn()
const mutate = vi.fn()
vi.mock('next-themes', () => ({ useTheme: () => ({ theme: 'system', setTheme }) }))
vi.mock('@/lib/api/client', () => ({ put: (...a: unknown[]) => put(...a) }))
vi.mock('@/lib/swr-mutate', () => ({
  mutate: (...a: unknown[]) => mutate(...a),
  accountMutate: vi.fn(),
}))
vi.mock('@/context/i18n-provider', () => ({
  useTranslation: () => ({ t: (_k: string, f: string) => f }),
}))

import { useChooseTheme } from '../theme-switch'

describe('header theme menu', () => {
  beforeEach(() => {
    setTheme.mockReset()
    put.mockReset()
    mutate.mockReset()
  })

  it('writes the account preference as well as the device theme: one setting', async () => {
    put.mockResolvedValue({ theme: 'dark' })
    const { result } = renderHook(() => useChooseTheme())
    result.current('dark')
    expect(setTheme).toHaveBeenCalledWith('dark')
    expect(put).toHaveBeenCalledWith(expect.stringContaining('/preferences'), { theme: 'dark' })
    await vi.waitFor(() => expect(mutate).toHaveBeenCalled())
  })

  it('keeps the choice on this device when the account cannot be written', async () => {
    put.mockRejectedValue(new Error('401'))
    const { result } = renderHook(() => useChooseTheme())
    expect(() => result.current('light')).not.toThrow()
    expect(setTheme).toHaveBeenCalledWith('light')
    await vi.waitFor(() => expect(put).toHaveBeenCalled())
    expect(mutate).not.toHaveBeenCalled()
  })
})
