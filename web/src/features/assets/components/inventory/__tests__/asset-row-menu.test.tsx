import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const denied = vi.hoisted(() => new Set<string>())
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: (p: string) => !denied.has(p) }),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), warning: vi.fn(), error: vi.fn() } }))

import { AssetRowMenu } from '../asset-row-menu'
import type { Asset } from '../../../types/asset.types'

const repository = {
  id: '11111111-2222-3333-4444-555555555555',
  name: 'example-org/api',
  type: 'repository',
  provider: 'github',
  repository: { fullName: 'example-org/api' },
} as unknown as Asset

async function openMenu(asset: Asset, props: Partial<Parameters<typeof AssetRowMenu>[0]> = {}) {
  render(<AssetRowMenu asset={asset} typeView={null} onScan={vi.fn()} {...props} />)
  await userEvent.click(screen.getByRole('button', { name: `Actions for ${asset.name}` }))
  return (await screen.findAllByRole('menuitem')).map((i) => i.textContent?.trim())
}

beforeEach(() => denied.clear())

describe('AssetRowMenu', () => {
  it('lists the details page, the asset actions, Edit, then Delete last', async () => {
    const items = await openMenu(repository, { onEdit: vi.fn(), onDelete: vi.fn() })
    expect(items).toEqual([
      'Open details page',
      'Copy name',
      'Scan',
      'Sync from source',
      'Edit',
      'Delete',
    ])
    expect(screen.getByRole('menuitem', { name: 'Delete' })).toHaveAttribute(
      'data-variant',
      'destructive'
    )
  })

  it('offers the crown-jewel toggle that fits the asset', async () => {
    const onToggle = vi.fn()
    const items = await openMenu(repository, { onToggleCrownJewel: onToggle })
    expect(items).toContain('Mark as crown jewel')
    await userEvent.click(screen.getByRole('menuitem', { name: 'Mark as crown jewel' }))
    expect(onToggle).toHaveBeenCalledWith(repository)
  })

  it('offers removal on a crown jewel', async () => {
    const items = await openMenu({ ...repository, isCrownJewel: true } as Asset, {
      onToggleCrownJewel: vi.fn(),
    })
    expect(items).toContain('Remove from crown jewels')
  })

  it('links the details page', async () => {
    await openMenu(repository)
    expect(screen.getByRole('menuitem', { name: 'Open details page' })).toHaveAttribute(
      'href',
      `/assets/${repository.id}`
    )
  })

  it('offers "Is it in scope?" only when the list allows it, linking the check', async () => {
    const domain = { ...repository, name: 'app.example.com', type: 'domain' } as unknown as Asset
    const items = await openMenu(domain, { canCheckScope: true })
    expect(items[1]).toBe('Is it in scope?')
    expect(screen.getByRole('menuitem', { name: 'Is it in scope?' })).toHaveAttribute(
      'href',
      '/scope?check=app.example.com'
    )
  })

  it('leaves "Is it in scope?" out by default', async () => {
    const items = await openMenu(repository)
    expect(items).not.toContain('Is it in scope?')
  })

  it('hides what the viewer may not do', async () => {
    denied.add('assets:write')
    // Without assets:write the list passes no Edit; without assets:delete no Delete.
    const items = await openMenu(repository)
    expect(items).toEqual(['Open details page', 'Copy name'])
  })

  it('hides Scan without scans:execute and keeps Sync', async () => {
    denied.add('scans:execute')
    const items = await openMenu(repository)
    expect(items).toEqual(['Open details page', 'Copy name', 'Sync from source'])
  })

  it('dims Sync with the reason on a repository added by hand', async () => {
    const manual = { ...repository, provider: 'local' } as unknown as Asset
    await openMenu(manual)
    const sync = screen.getByRole('menuitem', { name: /Sync from source/ })
    expect(sync).toHaveAttribute('aria-disabled', 'true')
    expect(sync).toHaveTextContent('Added by hand: connect a source-code integration to sync it')
  })

  it('asks the list before scanning', async () => {
    const onScan = vi.fn()
    await openMenu(repository, { onScan })
    await userEvent.click(screen.getByRole('menuitem', { name: 'Scan' }))
    expect(onScan).toHaveBeenCalledWith(repository)
  })
})
