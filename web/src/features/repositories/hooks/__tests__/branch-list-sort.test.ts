/**
 * The branch list asks for a sort the server knows. It takes ONE field
 * (branchSortColumns, server/internal/infra/postgres/branch_repository.go) and
 * falls back to the newest branches for anything else, which would leave the
 * default branch of a large repository out of the list.
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { renderHook, waitFor } from '@testing-library/react'
import { expect, it, vi } from 'vitest'

const asked = vi.hoisted(() => [] as string[])
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  get: async (url: string) => {
    asked.push(url)
    return { data: [], total: 0 }
  },
}))
vi.mock('@/context/tenant-provider', async (orig) => ({
  ...(await orig<typeof import('@/context/tenant-provider')>()),
  useTenant: () => ({ currentTenant: { id: 't1' } }),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: () => true }),
}))

import { LATEST_BRANCH, useRepositoryBranches } from '../use-repositories'

const server = readFileSync(
  resolve(process.cwd(), '../server/internal/infra/postgres/branch_repository.go'),
  'utf8'
)
const known = [
  ...server
    .split('branchSortColumns = map[string]string{')[1]
    .split('}')[0]
    .matchAll(/"(\w+)":/g),
].map((m) => m[1])

it('asks for the default branch first, in words the server knows', async () => {
  renderHook(() => useRepositoryBranches('r1'))
  await waitFor(() => expect(asked).toHaveLength(1))
  const sort = new URL(asked[0], 'http://localhost').searchParams.get('sort')
  expect(sort).toBe('-is_default')
  expect(known).toContain('is_default')
  expect(known).toContain(LATEST_BRANCH.sort.replace('-', ''))
})
