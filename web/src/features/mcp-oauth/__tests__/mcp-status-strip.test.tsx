import { render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

import type { McpPolicy } from '../api/connections'
import { McpStatusStrip } from '../components/mcp-status-strip'

vi.mock('@/features/pentest/lib/use-pentest-labels', () => ({
  useProfileLabels: () => ({ tlpLabel: (tlp: string) => tlp }),
}))

const scope = (name: string, write: boolean) => ({ scope: name, title: name, write })
const policy = (scopes: string[]) =>
  ({
    enabled: true,
    scopes,
    available_scopes: [
      scope('mcp:read', false),
      scope('mcp:work', true),
      scope('mcp:findings.work', true),
      scope('mcp:write', true),
    ],
    effective_refresh_days: 90,
    max_tlp: 'amber',
  }) as unknown as McpPolicy

describe('McpStatusStrip', () => {
  it.each([
    [[], 'Read and change'],
    [['mcp:read', 'mcp:findings.work'], 'Read and change'],
    [['mcp:read', 'mcp:work'], 'Read and comment'],
    [['mcp:read'], 'Read-only'],
  ])('says for the access %j: %s', (scopes, text) => {
    render(<McpStatusStrip policy={policy(scopes)} />)
    expect(screen.getByText(text)).toBeInTheDocument()
  })
})
