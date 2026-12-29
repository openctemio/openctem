/**
 * Pages keep their dialogs mounted. One that nobody has opened asks the server
 * for nothing; it asks when it opens.
 */
import type { ReactElement } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { act, render, waitFor } from '@testing-library/react'
import { SWRConfig, type Middleware } from 'swr'

vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', slug: 'acme' }, isLoading: false }),
}))
vi.mock('@/context/permission-provider', async (orig) => ({
  ...(await orig<typeof import('@/context/permission-provider')>()),
  usePermissions: () => ({ hasPermission: () => true }),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: () => true, hasPermission: () => true, permissions: [] }),
  useHasPermission: () => true,
}))

import { AddMemberToRoleDialog } from '@/features/access-control/components/add-member-to-role-dialog'
import { CreateRoleSheet } from '@/features/access-control/components/create-role-sheet'
import { EditRoleSheet } from '@/features/access-control/components/edit-role-sheet'
import { RoleDetailSheet } from '@/features/access-control/components/role-detail-sheet'
import type { Role } from '@/features/access-control'
import { WIDGET_SPEC_VERSION } from '@/features/dashboards/api/widget-spec'
import { WidgetConfigPanel } from '@/features/dashboards/editor/widget-config-panel'
import { WidgetGallery } from '@/features/dashboards/editor/widget-gallery'
import { AddMemberDialog } from '@/features/pentest/components/add-team-member-dialog'
import { TemplatePickerDialog } from '@/features/pentest/components/finding-editor/template-picker-dialog'
import { ConflictDialog } from '@/features/remediation-hub/components/conflict-dialog'
import { AcceptDialog } from '@/features/remediation-hub/components/suggestion-dialogs'
import { SuggestionPanel } from '@/features/remediation-hub/components/suggestion-panel'
import { AddPresetDialog } from '@/features/scan-profiles/components/add-preset-dialog'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const asked = new Set<string>()
/** The enabled features of the organization: every page reads them, for its menu. */
const PAGE_READS = '/api/v1/me/modules'
/** Records every address that is really read, and never answers. */
const record: Middleware = (next) => (key, fetcher, config) =>
  next(
    key,
    ((address: unknown) => {
      const url = String(Array.isArray(address) ? address[0] : address)
      if (url !== PAGE_READS) asked.add(url)
      return new Promise<never>(() => {})
    }) as typeof fetcher,
    config
  )
const show = (ui: ReactElement) => (
  <SWRConfig value={{ provider: () => new Map(), use: [record] }}>{ui}</SWRConfig>
)

/** SWR starts a read right after a render; two frames are ample. */
const settled = () => act(() => new Promise<void>((done) => setTimeout(done, 40)))

const noop = () => {}
const later = async () => {}
const role = {
  id: 'r1',
  name: 'Analyst',
  slug: 'analyst',
  is_system: false,
  permissions: [] as string[],
} as Role
const systemRole = { ...role, id: 'r2', slug: 'admin', is_system: true } as Role

const DIALOGS: [name: string, reads: RegExp, dialog: (open: boolean) => ReactElement][] = [
  [
    'new role',
    /permissions\/modules/,
    (open) => <CreateRoleSheet open={open} onOpenChange={noop} />,
  ],
  [
    'edit role',
    /permissions\/modules/,
    (open) => <EditRoleSheet role={open ? role : null} open={open} onOpenChange={noop} />,
  ],
  [
    'role details',
    /permissions\/modules/,
    (open) => <RoleDetailSheet role={open ? role : null} open={open} onOpenChange={noop} />,
  ],
  [
    'add people to a role',
    /members/,
    (open) => (
      <AddMemberToRoleDialog role={role} open={open} onOpenChange={noop} existingMembers={[]} />
    ),
  ],
  [
    'add to a campaign team',
    /members/,
    (open) => (
      <AddMemberDialog
        open={open}
        onOpenChange={noop}
        tenantId="t1"
        campaignId="c1"
        existingMemberIds={[]}
        onAdd={later}
        onAddGroup={later}
      />
    ),
  ],
  [
    'finding library',
    /pentest\/templates/,
    (open) => (
      <TemplatePickerDialog open={open} onOpenChange={noop} switching={false} onPick={noop} />
    ),
  ],
  [
    'accept a suggestion',
    /members/,
    (open) => (
      <AcceptDialog
        suggestion={null}
        open={open}
        onOpenChange={noop}
        onConfirm={noop}
        canAutoJoin
      />
    ),
  ],
  [
    'suggestion',
    /members/,
    (open) => (
      <SuggestionPanel
        suggestion={null}
        open={open}
        onOpenChange={noop}
        canWrite
        canOwnerAccept
        onAccept={noop}
        onEdit={noop}
        onDismiss={noop}
        onSnooze={noop}
      />
    ),
  ],
  [
    'conflicts of a suggestion',
    /members/,
    (open) => <ConflictDialog conflicts={[]} open={open} onOpenChange={noop} onResolve={noop} />,
  ],
  [
    'ready-made scan profile',
    /scan-profiles/,
    (open) => <AddPresetDialog open={open} onOpenChange={noop} />,
  ],
  [
    'add a widget',
    /widget-catalog/,
    (open) => (
      <WidgetGallery
        open={open}
        onOpenChange={noop}
        taken={new Set()}
        onAddMetric={noop}
        onAddNote={noop}
      />
    ),
  ],
  [
    'widget settings',
    /widget-catalog/,
    (open) => (
      <WidgetConfigPanel
        spec={
          open
            ? {
                v: WIDGET_SPEC_VERSION,
                id: 'w1',
                data: { kind: 'metric', metric: 'findings.open', filter: {}, time: {} },
                viz: { type: 'stat', options: {} },
              }
            : null
        }
        onCancel={noop}
        onApply={noop}
      />
    ),
  ],
]

beforeEach(() => asked.clear())

describe('a dialog the page keeps mounted', () => {
  it.each(DIALOGS)('%s: reads nothing until it is opened', async (_name, reads, dialog) => {
    const { rerender } = render(show(dialog(false)))
    await settled()
    expect([...asked]).toEqual([])

    rerender(show(dialog(true)))
    // The answer is still out: no list may say that it is empty.
    expect(document.body.textContent).not.toMatch(
      /No members (found|match)|No matching members|library is empty|No template matches|No widget|No permissions (found|available|match)/i
    )
    await waitFor(() => expect([...asked].some((address) => reads.test(address))).toBe(true))
  })

  it('role details: reads the members of the organization only for a team role', async () => {
    const members = () => [...asked].filter((a) => /\/members\?/.test(a))
    const { rerender } = render(show(<RoleDetailSheet role={role} open onOpenChange={noop} />))
    await waitFor(() => expect([...asked].join()).toMatch(/permissions\/modules/))
    expect(members()).toEqual([])
    rerender(show(<RoleDetailSheet role={systemRole} open onOpenChange={noop} />))
    await waitFor(() => expect(members()).toHaveLength(1))
  })
})
