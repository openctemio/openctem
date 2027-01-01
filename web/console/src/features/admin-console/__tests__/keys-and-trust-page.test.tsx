import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { useKeyInventory } from '../api/use-key-inventory'
import { sortEntries } from '../lib/key-inventory'
import type { AdminIdentity, KeyInventory, KeyInventoryEntry } from '../types'
import KeysAndTrustPage from '@console/app/(console)/system/keys-and-trust/page'

const mocks = vi.hoisted(() => ({ admin: { current: null as AdminIdentity | null } }))

vi.mock('../components/admin-console-shell', () => ({
  useAdmin: () => mocks.admin.current,
  useAdminOrNull: () => mocks.admin.current,
}))
vi.mock('../api/use-key-inventory', () => ({ useKeyInventory: vi.fn() }))
vi.mock('next/navigation', () => ({ usePathname: () => '/system/keys-and-trust' }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

function entry(patch: Partial<KeyInventoryEntry>): KeyInventoryEntry {
  return {
    id: 'session_key',
    group: 'installation',
    purpose: 'Signs sign-in sessions',
    kind: 'secret',
    source: 'derived',
    configured: true,
    status: 'healthy',
    never_rotate: false,
    ...patch,
  }
}

const inventory: KeyInventory = {
  generated_at: '2026-12-08T12:00:00Z',
  items: [
    entry({
      id: 'encryption_key',
      source: 'environment',
      never_rotate: true,
      setting: 'APP_ENCRYPTION_KEY',
    }),
    entry({ id: 'session_key' }),
    entry({
      id: 'sensor_ca',
      group: 'sensors',
      kind: 'certificate_authority',
      source: 'generated',
      algorithm: 'ECDSA P-256',
      fingerprint: 'AB:CD:EF',
      expires_at: '2026-12-20T00:00:00Z',
      status: 'expires_soon',
      followed_by: { sensors: 42, sensors_online: 40 },
    }),
    entry({ id: 'platform_ca', group: 'sensors', configured: false, status: 'unknown' }),
  ],
}

function mockData(data: KeyInventory | undefined) {
  vi.mocked(useKeyInventory).mockReturnValue({
    data,
    error: undefined,
    isLoading: !data,
    mutate: vi.fn(),
  } as unknown as ReturnType<typeof useKeyInventory>)
}

function signIn(permissions?: string[]) {
  mocks.admin.current = {
    id: 'a1',
    email: 'me@op.test',
    name: 'Me',
    role: 'readonly',
    ...(permissions ? { permissions } : {}),
  } as AdminIdentity
}

describe('Keys and trust page', () => {
  beforeEach(() => vi.clearAllMocks())

  it('lists every entry with its status, worst first, and no action button', async () => {
    signIn()
    mockData(inventory)
    render(<KeysAndTrustPage />)
    expect(useKeyInventory).toHaveBeenCalledWith(true)
    expect(screen.getAllByText('Encryption key').length).toBeGreaterThan(0)
    expect(screen.getAllByText('Expires soon').length).toBeGreaterThan(0)
    expect(screen.getAllByText('Not set up').length).toBeGreaterThan(0)
    // The never-rotated key carries a lock.
    expect(screen.getAllByLabelText('Never rotated').length).toBeGreaterThan(0)
    // Read-only: no rotate or revoke anywhere.
    expect(screen.queryByRole('button', { name: /rotate|revoke/i })).toBeNull()
  })

  it('opens the detail overlay with the public facts and the lock reason', async () => {
    signIn()
    mockData(inventory)
    render(<KeysAndTrustPage />)
    await userEvent.click(screen.getAllByText('Sensor certificate authority')[0])
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByText('ECDSA P-256')).toBeInTheDocument()
    expect(within(dialog).getByText('AB:CD:EF')).toBeInTheDocument()
    expect(within(dialog).getByText(/42 sensors, 40 online/)).toBeInTheDocument()

    await userEvent.keyboard('{Escape}')
    await userEvent.click(screen.getAllByText('Encryption key')[0])
    const enc = await screen.findByRole('dialog')
    expect(
      within(enc).getByText(/changing it would make stored credentials unreadable/i)
    ).toBeInTheDocument()
    expect(within(enc).getByText('APP_ENCRYPTION_KEY')).toBeInTheDocument()
  })

  it('opens the entry a link names (#sensor_ca)', async () => {
    signIn()
    mockData(inventory)
    window.location.hash = '#sensor_ca'
    render(<KeysAndTrustPage />)
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByText('AB:CD:EF')).toBeInTheDocument()
    window.location.hash = ''
  })

  it('sends no request without the permission', () => {
    signIn(['platform.console.read'])
    mockData(undefined)
    render(<KeysAndTrustPage />)
    expect(useKeyInventory).toHaveBeenCalledWith(false)
  })
})

describe('sortEntries', () => {
  it('puts expired and expiring first, entries not set up last, else keeps the API order', () => {
    const out = sortEntries([
      entry({ id: 'a' }),
      entry({ id: 'b', configured: false, status: 'unknown' }),
      entry({ id: 'c', status: 'expired' }),
      entry({ id: 'd', status: 'expires_soon' }),
      entry({ id: 'e' }),
    ])
    expect(out.map((e) => e.id)).toEqual(['c', 'd', 'a', 'e', 'b'])
  })
})
