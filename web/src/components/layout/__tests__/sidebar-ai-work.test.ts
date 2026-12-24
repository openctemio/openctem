import { renderHook } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

let aiWork = true
vi.mock('@/features/ai-checks/api/use-ai-usable', () => ({ useAIWorkShown: () => aiWork }))
vi.mock('@/lib/permissions/use-filtered-sidebar', () => ({
  useFilteredSidebarData: (data: unknown) => ({ data, isModulesLoading: false }),
}))

const { useSidebarNav } = await import('../use-sidebar-nav')
const urls = () =>
  renderHook(() => useSidebarNav())
    .result.current.data.navGroups.flatMap((g) => g.items)
    .map((i) => ('url' in i ? i.url : undefined))

describe('the menu', () => {
  it('has the AI work only when there is something to do there', () => {
    aiWork = true
    const all = urls()
    expect(all).toContain('/ai-work')
    aiWork = false
    expect(urls()).toEqual(all.filter((u) => u !== '/ai-work'))
  })
})
