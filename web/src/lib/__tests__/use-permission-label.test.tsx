import { describe, expect, it, vi } from 'vitest'
import { renderHook } from '@testing-library/react'

vi.mock('@/context/i18n-provider', () => ({
  useTranslation: () => ({
    t: (_k: string, f?: string, v?: Record<string, string>) =>
      (f ?? '').replace(/\{(\w+)\}/g, (_m, k: string) => v?.[k] ?? ''),
  }),
}))

import { usePermissionLabel } from '../use-permission-label'

describe('usePermissionLabel', () => {
  it('names a token in words, one by one, instead of "Other access" for all of them', () => {
    const { result } = renderHook(() => usePermissionLabel())
    expect(result.current('findings:read')).toBe('Read findings')
    const a = result.current('attack_surface:paths:read')
    const b = result.current('ctem:compensating_controls:write')
    expect(a).toBe('View attack paths')
    expect(b).not.toBe(a)
    expect(a).not.toContain(':')
    expect(b).not.toContain('_')
  })

  it('names something that is not a token by its own name (UX-198)', () => {
    const { result } = renderHook(() => usePermissionLabel())
    expect(result.current('???')).toBe('Other access: ???')
  })
})
