import { renderHook, waitFor } from '@testing-library/react'
import { SWRConfig } from 'swr'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import type { AIConfig } from '@/features/ai-triage/types/ai-triage.types'

const get = vi.fn()
let config: { data?: Partial<AIConfig>; error?: unknown } = {}
let moduleOn = true
vi.mock('@/lib/api/client', () => ({ get: (...a: unknown[]) => get(...a) }))
vi.mock('@/features/ai-triage/api/use-ai-triage-api', () => ({ useAIConfig: () => config }))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useModuleEnabled: () => moduleOn,
}))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't1' } }) }))
vi.mock('@/context/permission-provider', () => ({
  usePermissionsSafe: () => ({ hasPermission: () => true }),
}))

const { useAIUsable, useAIWorkShown } = await import('../use-ai-usable')
const wrapper = ({ children }: { children: React.ReactNode }) => (
  <SWRConfig value={{ provider: () => new Map() }}>{children}</SWRConfig>
)
const usable = () => renderHook(() => useAIUsable(), { wrapper }).result.current
const shown = () => renderHook(() => useAIWorkShown(), { wrapper }).result

beforeEach(() => {
  get.mockReset()
  config = {}
  moduleOn = true
})

describe('whether findings can be given to the AI', () => {
  it.each([
    ['set up and on', { isEnabled: true }, true],
    ['never set up', { isEnabled: false, reason: 'platform_not_configured' }, false],
    ['turned off', { isEnabled: false, reason: 'not_enabled' }, false],
    // The work waits for the next month by itself, so it may be given.
    ['the month is used up', { isEnabled: false, reason: 'budget_exhausted' }, true],
  ] as [string, Partial<AIConfig>, boolean][])('%s', (_, data, want) => {
    config = { data }
    expect(usable()).toBe(want)
  })

  it('is no while nobody knows yet, and without the module', () => {
    expect(usable()).toBe(false)
    config = { data: { isEnabled: true } }
    moduleOn = false
    expect(usable()).toBe(false)
  })
})

describe('the menu row "AI work"', () => {
  it('shows when AI is usable, without asking for the works', () => {
    config = { data: { isEnabled: true } }
    expect(shown().current).toBe(true)
    expect(get).not.toHaveBeenCalled()
  })

  it('without AI it shows only while a work exists', async () => {
    config = { data: { isEnabled: false, reason: 'platform_not_configured' } }
    get.mockResolvedValue({ data: [], total: 0 })
    const none = shown()
    await waitFor(() => expect(get).toHaveBeenCalledTimes(1))
    expect(none.current).toBe(false)
    get.mockResolvedValue({ data: [{}], total: 1 })
    const one = shown()
    await waitFor(() => expect(one.current).toBe(true))
  })

  it('asks nothing without the module, and stays when the setup cannot be read', () => {
    moduleOn = false
    config = { data: { isEnabled: false } }
    expect(shown().current).toBe(false)
    expect(get).not.toHaveBeenCalled()
    moduleOn = true
    config = { error: new Error('down') }
    expect(shown().current).toBe(true)
  })
})
