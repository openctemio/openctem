import { renderHook } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'

const swr = vi.fn()
const held = new Set<string>()

vi.mock('swr', () => ({ default: (key: string | null) => swr(key) }))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1' } }),
}))
vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({ hasPermission: (p: string) => held.has(p) }),
}))

const { useFindingAttachments } = await import('../use-finding-attachments')

const requested = (source: string) => {
  swr.mockClear()
  renderHook(() => useFindingAttachments('f1', source))
  return swr.mock.calls[0][0] !== null
}

describe('which permission the uploaded files need', () => {
  beforeEach(() => held.clear())

  it.each(['manual', 'bug_bounty', 'red_team'])('a %s finding follows findings:read', (source) => {
    held.add('findings:read')
    expect(requested(source)).toBe(true)
    held.clear()
    held.add('pentest:findings:read')
    expect(requested(source)).toBe(false)
  })

  it('a pentest finding follows pentest:findings:read', () => {
    held.add('pentest:findings:read')
    expect(requested('pentest')).toBe(true)
    held.clear()
    held.add('findings:read')
    expect(requested('pentest')).toBe(false)
  })

  it('a scanner finding asks for no files', () => {
    held.add('findings:read')
    held.add('pentest:findings:read')
    expect(requested('sast')).toBe(false)
  })
})
