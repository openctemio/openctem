import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import AuditLogPage from '../page'

const mockUseAuditLogs = vi.fn()
vi.mock('@/features/organization', async (orig) => ({
  ...(await orig<object>()),
  useAuditLogs: () => mockUseAuditLogs(),
  useAuditExport: () => ({ run: vi.fn(), isExporting: false }),
}))
vi.mock('@/lib/permissions', () => ({
  Permission: { AuditRead: 'audit:read' },
  useHasPermission: () => true,
  usePermissions: () => ({ isAdmin: () => true }),
}))
vi.mock('@/hooks/use-list-params', () => ({
  useListParams: () => ({
    pagination: { pageIndex: 0, pageSize: 20 },
    setPagination: vi.fn(),
    setPage: vi.fn(),
  }),
}))

// The shape GET /api/v1/audit-logs sends (pkg/domain/audit, Changes).
const LOG = {
  id: 'l1',
  action: 'tenant.settings_updated',
  actor_email: 'owner@example.com',
  resource_type: 'settings',
  resource_id: 'r1',
  result: 'success',
  severity: 'medium',
  timestamp: '2026-12-01T00:00:00Z',
  changes: {
    before: {
      'security.mfa_required': true,
      'security.ip_allowlist': ['192.0.2.1', '192.0.2.2'],
      smtp_password: '[changed]',
      untouched: 1,
    },
    after: {
      'security.mfa_required': false,
      'security.ip_allowlist': [],
      smtp_password: '[changed]',
      untouched: 1,
      session_hours: 0,
    },
  },
}

describe('audit log: what an event changed', () => {
  beforeEach(() => {
    window.history.replaceState(null, '', '/settings/audit-log')
    mockUseAuditLogs.mockReturnValue({
      logs: [LOG],
      total: 1,
      isLoading: false,
      isError: false,
      mutate: vi.fn(),
    })
  })

  it('shows each changed field with its old and its new value', async () => {
    render(<AuditLogPage />)
    await userEvent.click(screen.getAllByRole('row')[1])
    const sheet = await screen.findByRole('dialog')
    const values = (label: string) => {
      const row = within(sheet).getByText(label).closest('li')!
      return [...row.querySelectorAll('dd')].map((d) => d.textContent)
    }
    expect(values('Security: mfa required')).toEqual(['Yes', 'No'])
    expect(values('Security: ip allowlist')).toEqual(['192.0.2.1, 192.0.2.2', 'Empty list'])
    // A field on one side only, and a value of 0, which is a value.
    expect(values('Session hours')).toEqual(['Not set', '0'])
    // A secret is never shown, only that it changed.
    expect(values('Smtp password')).toEqual([
      'Changed, value not shown',
      'Changed, value not shown',
    ])
    expect(within(sheet).queryByText('Untouched')).toBeNull()
  })

  // On a phone "admin.scope.example.com" broke inside "com".
  it('lets a long name wrap at its separators only', async () => {
    const host = 'admin.scope-one.example.com'
    mockUseAuditLogs.mockReturnValue({
      logs: [{ ...LOG, metadata: { host }, changes: { before: {}, after: { target: host } } }],
      total: 1,
      isLoading: false,
      isError: false,
      mutate: vi.fn(),
    })
    render(<AuditLogPage />)
    await userEvent.click(screen.getAllByRole('row')[1])
    const sheet = await screen.findByRole('dialog')
    const shown = within(sheet).getAllByText(
      (_, el) => el?.tagName === 'SPAN' && el.textContent === host
    )
    expect(shown).toHaveLength(2)
    for (const el of shown) {
      expect(el.querySelectorAll('wbr')).toHaveLength(4)
      expect(el).not.toHaveClass('break-all')
    }
  })
})

describe('audit log: a change by the platform', () => {
  it('says platform administrator', () => {
    window.history.replaceState(null, '', '/settings/audit-log')
    mockUseAuditLogs.mockReturnValue({
      logs: [{ ...LOG, action: 'platform.setting_changed', actor_email: 'platform-admin' }],
      total: 1,
      isLoading: false,
      isError: false,
      mutate: vi.fn(),
    })
    render(<AuditLogPage />)
    expect(screen.getAllByText('Platform administrator').length).toBeGreaterThan(0)
    expect(screen.queryByText('platform-admin')).not.toBeInTheDocument()
  })

  it('names the person of a support session', () => {
    window.history.replaceState(null, '', '/settings/audit-log')
    mockUseAuditLogs.mockReturnValue({
      logs: [
        {
          ...LOG,
          action: 'support.session_started',
          actor_email: 'platform-admin',
          actor_name: 'Ann Lee',
        },
      ],
      total: 1,
      isLoading: false,
      isError: false,
      mutate: vi.fn(),
    })
    render(<AuditLogPage />)
    expect(screen.getAllByText('Ann Lee (platform administrator)').length).toBeGreaterThan(0)
  })
})
