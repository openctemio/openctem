/**
 * The edit dialogs of the console, each opened for real: text typed in one is
 * not dropped by Escape. A new edit dialog with typed fields belongs here.
 */
import type { ComponentType } from 'react'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { watchUnsavedInput } from '@/lib/unsaved-input'

// Lists behind a picker stay loading: no dialog needs one to hold its text.
const loading = vi.hoisted(() => () => new Promise(() => {}))
// The default-branch dialog shows its field once the branches are read or not
// readable; every other list stays loading.
const read = vi.hoisted(
  () => (url: unknown) =>
    String(url).includes('/branches')
      ? Promise.reject(new Error('no branches'))
      : new Promise(() => {})
)
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  get: read,
  post: loading,
  fetcher: read,
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('@/context/tenant-provider', async (orig) => ({
  ...(await orig<typeof import('@/context/tenant-provider')>()),
  useTenant: () => ({ currentTenant: { id: 't1', name: 'Example', role: 'owner' }, tenants: [] }),
}))
vi.mock('@/context/permission-provider', async (orig) => {
  const all = {
    permissions: [],
    isLoading: false,
    error: null,
    hasPermission: () => true,
    hasAnyPermission: () => true,
    hasAllPermissions: () => true,
  }
  return {
    ...(await orig<typeof import('@/context/permission-provider')>()),
    usePermissions: () => all,
    usePermissionsSafe: () => all,
  }
})
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: () => true, hasPermission: () => true, canAny: () => true }),
  useHasPermission: () => true,
}))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const id = '0b6f3c1e-0000-4000-8000-000000000001'
const base = {
  id,
  name: 'Example',
  description: 'Example',
  status: 'active',
  config: {},
  metadata: {},
}

type Case = [name: string, load: () => Promise<unknown>, props?: Record<string, unknown>]
const from =
  (m: () => Promise<object>, name: string): Case[1] =>
  async () =>
    (await m())[name as never]

const CASES: Case[] = [
  [
    'wordlist',
    from(() => import('@/features/wordlists/components/wordlist-dialog'), 'WordlistDialog'),
    { wordlist: null },
  ],
  ['tool', from(() => import('@/features/tools/components/add-tool-dialog'), 'AddToolDialog')],
  [
    'scan zone',
    from(() => import('@/features/scan-zones/components/scan-zone-dialog'), 'ScanZoneDialog'),
  ],
  [
    'proxy pool',
    from(() => import('@/features/proxy-pools/components/pool-dialog'), 'PoolDialog'),
    { pool: null },
  ],
  [
    'content rule',
    from(
      () => import('@/features/content-rules/components/content-rule-dialog'),
      'ContentRuleDialog'
    ),
    { rule: null },
  ],
  [
    'scan window',
    from(() => import('@/features/scan-windows/components/policy-dialog'), 'PolicyDialog'),
    { policy: null, sources: { options: {}, names: {}, canRead: {}, loading: false } },
  ],
  [
    'VEX statement',
    from(
      () => import('@/features/components/components/vex-statement-dialog'),
      'VexStatementDialog'
    ),
    { productId: id, statement: null },
  ],
  [
    'sub-status',
    from(
      () => import('@/features/findings/components/lifecycle/sub-status-dialog'),
      'SubStatusDialog'
    ),
    { status: 'confirmed', colors: ['blue'], nextSortOrder: 1 },
  ],
  [
    'retest check',
    from(
      () => import('@/features/findings/components/detail/retest-check-editor-dialog'),
      'RetestCheckEditorDialog'
    ),
    { findingId: id, initial: null, initialPath: '/login' },
  ],
  [
    'Tenable connector',
    from(
      () => import('@/features/integrations/components/scanners/tenable-connector-dialog'),
      'TenableConnectorDialog'
    ),
  ],
  [
    'routing rules',
    from(
      () => import('@/features/integrations/components/routing-rules-dialog'),
      'RoutingRulesDialog'
    ),
    {
      integration: {
        ...base,
        config: { ticketing: { routing: [{ project_key: 'PAY', match: {} }] } },
      },
    },
  ],
  [
    'notification channel',
    from(
      () => import('@/features/notifications/components/edit-notification-dialog'),
      'EditNotificationDialog'
    ),
    { integration: { ...base, provider: 'webhook' } },
  ],
  [
    'code connection',
    from(
      () => import('@/features/scm-connections/components/edit-connection-dialog'),
      'EditConnectionDialog'
    ),
    { connection: { ...base, provider: 'github' } },
  ],
  [
    'credential',
    from(
      () => import('@/features/secret-store/components/edit-credential-dialog'),
      'EditCredentialDialog'
    ),
    { credential: { ...base, credential_type: 'api_key' } },
  ],
  [
    'capability',
    from(
      () => import('@/features/capabilities/components/edit-capability-dialog'),
      'EditCapabilityDialog'
    ),
    { capability: { ...base, display_name: 'Example' } },
  ],
  [
    'scan profile',
    from(
      () => import('@/features/scan-profiles/components/edit-scan-profile-dialog'),
      'EditScanProfileDialog'
    ),
    { profile: { ...base, quality_gate: { enabled: false }, tools_config: {}, tags: [] } },
  ],
  [
    'default branch',
    from(
      () => import('@/features/repositories/components/set-default-branch-dialog'),
      'SetDefaultBranchDialog'
    ),
    { repositoryId: id },
  ],
  [
    'package',
    from(
      () => import('@/features/content-catalog/components/package-action-dialog'),
      'PackageActionDialog'
    ),
    { kind: 'yank', packageId: 'example', versions: [{ version: '1.0.0', status: 'published' }] },
  ],
  [
    'scope entry',
    from(
      () => import('@/features/scope/components/scope-entry-edit-dialog'),
      'ScopeEntryEditDialog'
    ),
    { entry: { ...base, pattern: 'example.com', target_type: 'domain', max_tier: 't1' } },
  ],
  [
    'member access',
    from(
      () => import('@/features/organization/components/member-access-dialog'),
      'MemberAccessDialog'
    ),
    { member: { ...base, user_id: id, email: 'a@example.com', role: 'member' } },
  ],
  [
    'SLA policy',
    from(() => import('@/features/sla/components/sla-policy-dialog'), 'SlaPolicyDialog'),
    {
      policy: {
        ...base,
        critical_days: 7,
        high_days: 30,
        medium_days: 60,
        low_days: 90,
        info_days: 0,
        warning_threshold_pct: 80,
      },
    },
  ],
  [
    'cycle charter',
    from(() => import('@/features/cycles/components/charter-editor-sheet'), 'CharterEditorSheet'),
    { cycle: { ...base, status: 'planning', charter: {} } },
  ],
  [
    'sensor grant',
    from(
      () => import('@/features/sensors/components/sensor-grant-edit-dialog'),
      'SensorGrantEditDialog'
    ),
    {
      sensorId: id,
      grant: {
        sensor_id: id,
        profile: 'easm-external',
        legacy_broad: false,
        trust_level: 'new',
        job_types: ['scan'],
        zone_ids: null,
        tools: ['nuclei'],
        capabilities: null,
        tier_ceiling: 1,
        target_network: 'public',
        target_cidrs: ['192.0.2.0/24'],
        target_domains: null,
        allow_credentials: false,
        allow_push_ingest: false,
        remote_actions: [],
        version: 1,
      },
    },
  ],
]

describe('an edit dialog keeps typed text', () => {
  let stop = () => {}
  beforeEach(() => {
    stop = watchUnsavedInput()
  })
  afterEach(() => stop())

  it.each(CASES)('%s', async (_name, load, props) => {
    const user = userEvent.setup()
    const onOpenChange = vi.fn()
    const Dialog = (await load()) as ComponentType<Record<string, unknown>>
    render(<Dialog open onOpenChange={onOpenChange} {...props} />)
    const dialog = await screen.findByRole('dialog')
    const field = await waitFor(() => {
      const f = within(dialog)
        .getAllByRole('textbox')
        .find((e) => !(e as HTMLInputElement).disabled && !(e as HTMLInputElement).readOnly)
      if (!f) throw new Error('no field to type in')
      return f
    })
    await user.type(field, 'x1')
    await user.keyboard('{Escape}')
    expect(await screen.findByText('Discard your changes?')).toBeInTheDocument()
    expect(onOpenChange).not.toHaveBeenCalled()
    await user.click(screen.getByRole('button', { name: 'Keep editing' }))
    expect((field as HTMLInputElement).value.toLowerCase()).toContain('x1')
  })
})
