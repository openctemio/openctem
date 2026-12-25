/**
 * A repository added from the code host says that the code host named its
 * default branch: without that word the server takes the name for a person's
 * choice and a branch renamed at the host is not followed.
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { act, renderHook } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'

const post = vi.fn()

vi.mock('@/lib/api/client', () => ({
  get: vi.fn(),
  put: vi.fn(),
  del: vi.fn(),
  post: (...args: unknown[]) => post(...args),
}))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't' } }) }))

import { useCreateRepository } from '../hooks/use-repositories'

describe('default branch of an added repository', () => {
  beforeEach(() => {
    post.mockReset()
    post.mockResolvedValue({ id: 'a' })
  })

  it('passes on who named it', async () => {
    const { result } = renderHook(() => useCreateRepository())
    await act(async () => {
      await result.current.trigger({
        name: 'shop',
        fullName: 'acme/shop',
        defaultBranch: 'develop',
        defaultBranchSource: 'code_host',
      })
    })
    expect(post).toHaveBeenCalledWith(
      '/api/v1/assets/repository',
      expect.objectContaining({
        default_branch: 'develop',
        default_branch_source: 'code_host',
      })
    )
  })

  it('is said by the sync dialog', () => {
    const dialog = readFileSync(
      resolve(__dirname, '../../scm-connections/components/sync-repositories-dialog.tsx'),
      'utf8'
    )
    expect(dialog).toMatch(
      /defaultBranch: repo\.default_branch,\s+defaultBranchSource: 'code_host'/
    )
  })
})
