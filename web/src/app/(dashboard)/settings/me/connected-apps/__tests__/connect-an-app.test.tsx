/**
 * The person's own connected applications lead to the page that connects one,
 * for who may open it; when connecting cannot work, the reason stands there.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

import type { McpConnection, McpStatus } from '@/features/mcp-oauth/api/connections'

const API_KEYS_READ = 'integrations:api_keys:read'
/** What the roles hold on the server (role_mapping.go). */
const ROLES: Record<string, string[]> = {
  member: ['findings:read', API_KEYS_READ],
  viewer: ['findings:read', API_KEYS_READ],
  fixer: ['findings:read', 'findings:fix_apply'],
}
let held: string[] = []
let connections: McpConnection[] = []
let status: Partial<McpStatus> | undefined
let own: { role: string; can_change: boolean } | undefined
const asked: string[] = []

vi.mock('@/lib/permissions', async (original) => ({
  ...(await original<typeof import('@/lib/permissions')>()),
  useHasPermission: (p: string) => held.includes(p),
  useCanMutate: () => false,
}))
vi.mock('@/features/mcp-oauth/api/connections', () => ({
  useMyConnections: () => ({ data: { data: connections }, isLoading: false, mutate: vi.fn() }),
  useMcpStatus: (on: boolean) => {
    if (on) asked.push('status')
    return { data: on ? status : undefined, isLoading: on && !status }
  },
  useMyReach: () => ({ data: undefined }),
  readAsMeMyConnection: vi.fn(),
  revokeMyConnection: vi.fn(),
  scopeMyConnection: vi.fn(),
  stopMyDetails: vi.fn(),
  setAskFirst: vi.fn(),
}))
vi.mock('@/features/ai-access/api/use-ai-access', () => ({
  useOwnAccess: () => ({ data: own, isLoading: false }),
}))
vi.mock('next/navigation', async (original) => ({
  ...(await original<typeof import('next/navigation')>()),
  useRouter: () => ({ push: vi.fn() }),
}))

import ConnectedAppsPage from '../page'

const one = {
  id: 'c1',
  client_name: 'Claude Code',
  client_id: 'https://claude.example/client.json',
  client_kind: 'metadata_document',
  user_id: 'u',
  scopes: ['mcp:read'],
  created_at: '2026-12-01T00:00:00Z',
  expires_at: '2027-01-01T00:00:00Z',
} as McpConnection
const link = () => screen.queryByRole('link', { name: 'Connect an AI app' })

beforeEach(() => {
  held = ROLES.member
  connections = []
  status = { enabled: true }
  own = { role: 'use', can_change: false }
  asked.length = 0
})

describe('connecting an application from the own list', () => {
  it.each(['member', 'viewer'])('is offered to a %s, with and without one', (role) => {
    held = ROLES[role]
    const { unmount } = render(<ConnectedAppsPage />)
    expect(screen.getByText('No connected applications')).toBeVisible()
    expect(link()).toHaveAttribute('href', '/settings/mcp')
    unmount()
    connections = [one]
    render(<ConnectedAppsPage />)
    expect(screen.getByText('Claude Code')).toBeVisible()
    expect(link()).toHaveAttribute('href', '/settings/mcp')
  })

  it('is not offered, nor asked about, without the right to open the page', () => {
    held = ROLES.fixer
    render(<ConnectedAppsPage />)
    expect(screen.getByText('No connected applications')).toBeVisible()
    expect(link()).toBeNull()
    expect(asked).toEqual([])
  })

  it('says so while connecting is switched off', () => {
    status = { enabled: false }
    render(<ConnectedAppsPage />)
    expect(link()).toBeNull()
    expect(screen.getByText('MCP is turned off for this organization')).toBeVisible()
    expect(screen.getByText('Ask an owner of the organization to turn it on.')).toBeVisible()
    // There are no commands on this page.
    expect(screen.queryByText(/commands below/)).toBeNull()
  })

  it('says so to a person who is not on the list of who can use AI', () => {
    own = { role: 'none', can_change: false }
    connections = [one]
    render(<ConnectedAppsPage />)
    expect(link()).toBeNull()
    expect(screen.getByText(/adds you under .Who can use AI./)).toBeVisible()
    expect(screen.getByText('Claude Code')).toBeVisible()
  })

  it('offers nothing while it is not known', () => {
    status = undefined
    render(<ConnectedAppsPage />)
    expect(link()).toBeNull()
  })
})
