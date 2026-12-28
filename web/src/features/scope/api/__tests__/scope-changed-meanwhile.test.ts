/**
 * Somebody else changed an entry or an exclusion first: the scope lists are
 * loaded again, and the error still reaches the page.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn(), del: vi.fn() }))
const mutate = vi.hoisted(() => vi.fn(async () => undefined))
vi.mock('@/lib/api/client', () => api)
vi.mock('@/lib/swr-mutate', () => ({ mutate }))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: null }) }))

const scope = await import('../use-scope-api')

const changes: [string, () => Promise<unknown>][] = [
  ['correct an entry', () => scope.updateScopeTarget('e1', {})],
  ['approve an entry', () => scope.approveScopeTarget('e1')],
  ['reject an entry', () => scope.rejectScopeTarget('e1')],
  ['turn an entry off', () => scope.setScopeTargetActive('e1', false)],
  ['edit an exclusion', () => scope.updateScopeExclusion('x1', {})],
  ['decide an exclusion', () => scope.decideScopeExclusion('x1', true)],
  ['lift an exclusion', () => scope.setScopeExclusionActive('x1', false)],
  ['remove an exclusion', () => scope.deleteScopeExclusion('x1')],
]

describe('a change somebody else was faster than', () => {
  beforeEach(() => mutate.mockClear())
  const fail = (code: string) => {
    const err = Object.assign(new Error('refused'), { code })
    for (const call of [api.post, api.put, api.del]) call.mockRejectedValue(err)
    return err
  }

  it.each(changes)('%s: loads the lists again', async (_name, change) => {
    const err = fail('SCOPE_ENTRY_CHANGED')
    await expect(change()).rejects.toBe(err)
    expect(mutate).toHaveBeenCalledTimes(1)
  })

  it('leaves the lists alone after another refusal', async () => {
    const err = fail('SCOPE_ENTRY_NEEDS_FULL_ACCESS')
    await expect(scope.deleteScopeExclusion('x1')).rejects.toBe(err)
    expect(mutate).not.toHaveBeenCalled()
  })
})
