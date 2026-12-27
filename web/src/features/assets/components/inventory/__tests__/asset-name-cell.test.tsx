/**
 * The inventory Name cell: long names cut in the middle (both ends kept), a
 * copy button that copies the full name, a certificate read by its subject
 * name with the asset name below, and discovered values drawn as text.
 */
import { describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import { TooltipProvider } from '@/components/ui/tooltip'
import { AssetNameCell, NAME_MAX } from '../asset-name-cell'
import type { Asset } from '../../../types'

vi.mock('next/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
  useLinkStatus: () => ({ pending: false }),
}))
const copied: string[] = []
vi.mock('@/lib/clipboard', () => ({
  copyToClipboard: async (s: string) => {
    copied.push(s)
    return true
  },
}))

const asset = (over: Partial<Asset>): Asset =>
  ({ id: 'a1', name: 'x', type: 'domain', metadata: {}, tags: [], ...over }) as Asset

function cell(a: Asset, onOpen = vi.fn()) {
  render(
    <TooltipProvider>
      <AssetNameCell asset={a} href={`/assets/${a.id}`} onOpen={onOpen} />
    </TooltipProvider>
  )
  return onOpen
}

describe('AssetNameCell', () => {
  it('says why an asset is out of scope', () => {
    cell(asset({ name: 'shop.example.com', outOfScope: true, outOfScopeKind: 'archived' }))
    expect(screen.getByLabelText('Out of scope, archived')).toHaveTextContent('Archived')
    cell(asset({ name: 'plc.example.com', outOfScopeKind: 'do_not_scan' }))
    expect(screen.getByText('Do not scan')).toBeInTheDocument()
  })

  it('cuts a long name in the middle, keeping both ends, with the full name as its label', () => {
    const name = 'sha256:9f2c4e1a7b3d8e0f5a6c2b9d4e7f1a3c8b5d0e2f6a9c4b7d1e3f8a5c0b2d6e9f'
    cell(asset({ name, type: 'service' }))
    const link = screen.getByRole('link', { name })
    expect(link).toHaveAttribute('href', '/assets/a1')
    const shown = link.textContent ?? ''
    expect(Array.from(shown)).toHaveLength(NAME_MAX)
    expect(shown.startsWith('sha256:9f2c')).toBe(true)
    expect(shown.endsWith('c0b2d6e9f')).toBe(true)
    expect(shown).toContain('…')
  })

  it('a short name is shown whole', () => {
    cell(asset({ name: 'mail.example.com' }))
    expect(screen.getByRole('link', { name: 'mail.example.com' })).toHaveTextContent(
      'mail.example.com'
    )
  })

  it('copies the full name without opening the row', async () => {
    const onOpen = cell(asset({ name: 'api.example.com:443' }))
    fireEvent.click(screen.getByRole('button', { name: 'Copy api.example.com:443' }))
    await screen.findByRole('button', { name: 'Copied' })
    expect(copied).toContain('api.example.com:443')
    expect(onOpen).not.toHaveBeenCalled()
  })

  it('a repository shows its path, then its host, and copies both', () => {
    cell(asset({ name: 'git.example.com/group/acme/shop', type: 'repository' }))
    const link = screen.getByRole('link', { name: 'git.example.com/group/acme/shop' })
    expect(link).toHaveTextContent(/^group\/acme\/shop$/)
    expect(screen.getByText('git.example.com')).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: 'Copy git.example.com/group/acme/shop' })
    ).toBeInTheDocument()
  })

  it.each(['shop', 'acme/shop'])('a repository without a host is shown as it is: %s', (name) => {
    cell(asset({ name, type: 'repository' }))
    expect(screen.getByRole('link', { name })).toHaveTextContent(name)
  })

  it('a certificate shows its subject name, with the asset name below', () => {
    cell(
      asset({
        type: 'certificate',
        name: 'sha256:4be1a0c977d2e0f13aa',
        metadata: { subject_cn: '*.shop.example.com', sans: 'shop.example.com,www.example.com' },
      })
    )
    const link = screen.getByRole('link')
    expect(link).toHaveTextContent('*.shop.example.com')
    expect(screen.getByText('sha256:4be1a0c977d2e0f13aa')).toBeInTheDocument()
  })

  it('draws a hostile name as text', () => {
    cell(asset({ name: '<img src=x onerror=alert(1)>' }))
    const c = screen.getByTestId('asset-name-cell')
    expect(c.querySelector('img')).toBeNull()
    expect(c.textContent).toContain('<img')
  })

  it('shows the type beside the name, giving way before the name does', () => {
    // At the 200 px floor (1024 px screens) the type label took the name's
    // width and cut it to a few letters; it now shrinks (to its ellipsis)
    // first. A fixed 18rem threshold hid it even when the column held both.
    render(
      <TooltipProvider>
        <AssetNameCell
          asset={asset({ name: 'payments-gateway.example.com' })}
          href="/assets/a1"
          onOpen={vi.fn()}
          subtitle="Domain"
        />
      </TooltipProvider>
    )
    const cellEl = screen.getByTestId('asset-name-cell')
    expect(cellEl.className).toContain('@container/name')
    const type = cellEl.querySelector('[data-slot="asset-type-line"]')!
    expect(type.textContent).toBe('Domain')
    const classes = type.className.split(' ')
    expect(classes).toEqual(expect.arrayContaining(['min-w-0', 'shrink-[999]', 'truncate']))
    expect(classes).not.toContain('hidden')
    // The name never shrinks before the type.
    const name = cellEl.querySelector('a')!
    expect(name.className).not.toContain('shrink-[999]')
  })
})
