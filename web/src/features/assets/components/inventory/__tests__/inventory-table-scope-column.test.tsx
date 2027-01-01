import { beforeEach, describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

const scope = vi.hoisted(() => ({ declared: true as boolean | undefined }))

vi.mock('../../asset-detail-sheet', () => ({ AssetDetailSheet: () => null }))
vi.mock('@/features/scope', () => ({
  ScopeCheckBadge: () => null,
  useScopeCheck: () => ({ resultFor: () => undefined, data: undefined }),
}))
vi.mock('@/features/scope/api/use-scope-declared', () => ({
  useScopeDeclared: () => scope.declared,
}))
vi.mock('@/features/asset-types/api/use-asset-type-registry', () => ({
  useAssetTypeRegistry: () => ({ data: undefined, classAndLens: () => '' }),
}))
vi.mock('../../../hooks/use-asset-tags', () => ({ useAssetTags: () => ({ data: [] }) }))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: () => true }),
}))

import { InventoryTable } from '../inventory-table'
import type { Asset } from '../../../types/asset.types'

const held = {
  id: '11111111-2222-3333-4444-555555555551',
  name: 'old.example.com',
  type: 'subdomain',
  status: 'active',
  criticality: 'medium',
  exposure: 'public',
  scope: 'external',
  findingCount: 0,
  riskScore: 10,
  riskScored: true,
  lastSeen: new Date().toISOString(),
  triage: { scanAllowed: false, scanRefusalCode: 'guardrailed' },
} as unknown as Asset

const renderTable = () =>
  render(
    <InventoryTable
      assets={[held]}
      total={1}
      page={1}
      pageSize={20}
      onPageChange={() => {}}
      onSortChange={() => {}}
      resetSelectionKey={0}
      hasFilters={false}
    />
  )

describe('InventoryTable scope standing', () => {
  beforeEach(() => {
    scope.declared = true
  })

  it('shows the column when the organization has a scope', () => {
    renderTable()
    expect(screen.getByRole('columnheader', { name: 'Scope' })).toBeInTheDocument()
    expect(screen.getAllByText('Guardrail hold').length).toBeGreaterThan(0)
  })

  it('keeps it when that is not known', () => {
    scope.declared = undefined
    renderTable()
    expect(screen.getByRole('columnheader', { name: 'Scope' })).toBeInTheDocument()
  })

  it('has no column and no hold chip when no scope was declared', () => {
    scope.declared = false
    renderTable()
    expect(screen.queryByRole('columnheader', { name: 'Scope' })).not.toBeInTheDocument()
    expect(screen.queryByText('Guardrail hold')).not.toBeInTheDocument()
  })
})
