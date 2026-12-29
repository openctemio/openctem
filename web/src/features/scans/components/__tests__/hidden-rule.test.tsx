/**
 * A rule that chooses assets, for a person who may not see every name in it:
 * the server keeps the condition, leaves its value out and marks it
 * `value_hidden`. The pages say so, and no form sends that view back as a rule.
 */
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'

const calls = vi.hoisted(() => ({
  update: vi.fn(),
  clone: vi.fn(),
  preview: vi.fn(),
}))
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  post: calls.preview,
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1' } }),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  Can: ({ children }: { children: React.ReactNode }) => <>{children}</>,
  usePermissions: () => ({ can: () => true }),
  useHasPermission: () => false,
}))
vi.mock('@/features/asset-types/api/use-asset-type-registry', () => ({
  useAssetTypeRegistry: () => ({ registry: { types: [] } }),
}))
vi.mock('@/features/business-units/api/use-business-units', () => ({
  useBusinessUnitNames: () => ({ data: { data: [] } }),
}))
vi.mock('@/features/remediation-hub/api/use-owner-names', () => ({
  useOwnerNames: () => ({ users: [], groups: [] }),
}))
vi.mock('@/lib/api/scan-hooks', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/scan-hooks')>()),
  useUpdateScanConfig: () => ({ trigger: calls.update, isMutating: false }),
  useCloneScanConfig: () => ({ trigger: calls.clone, isMutating: false }),
  invalidateScanConfigsCache: vi.fn(),
}))
vi.mock('@/lib/api/scan-zone-hooks', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/scan-zone-hooks')>()),
  useScanZones: () => ({ data: undefined }),
}))
vi.mock('@/lib/api/scan-workflow-hooks', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/scan-workflow-hooks')>()),
  useScanWorkflow: () => ({ data: undefined }),
  useScanWorkflows: () => ({ data: undefined }),
}))
vi.mock('@/features/asset-groups', () => ({ useAllAssetGroups: () => ({ data: [] }) }))
vi.mock('../../hooks/use-targets-check', () => ({
  useTargetsCheck: () => ({
    check: { available: false, isLoading: false, results: undefined },
    readiness: { state: 'unknown', scannable: 0, unresolved: [], refused: 0 },
    sent: [],
  }),
}))
vi.mock('../new-scan/basic-info-step', () => ({
  BasicInfoStep: ({ onChange }: { onChange: (d: { name: string }) => void }) => (
    <button type="button" onClick={() => onChange({ name: 'Renamed' })}>
      rename
    </button>
  ),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), warning: vi.fn() } }))

import { AssetSelectionEditor } from '@/features/assets/components/selection'
import type { AssetSelectionDocument } from '@/features/assets/lib/asset-selection'
import type { ScanConfig } from '@/lib/api/scan-types'
import type { ScanRun } from '@/lib/api/scan-workflow-types'
import { CloneScanDialog } from '../clone-scan-dialog'
import { EditScanDialog } from '../edit-scan-dialog'
import { RunSelectionFacts, ScanSelectionFacts } from '../selection-notes'

const tag = { field: 'tag', op: 'in', value: ['env:prod'] }
const hidden = { field: 'domain', op: 'in', value_hidden: true }
const doc = (filter: Record<string, unknown>): AssetSelectionDocument => ({ v: 1, filter })
const shapes: [string, AssetSelectionDocument, RegExp][] = [
  ['the only condition', doc(hidden), /Domain and names below it: names hidden/],
  ['one of two', doc({ all: [tag, hidden] }), /env:prod, Domain and names below it: names hidden/],
  [
    'an exception',
    doc({ all: [tag, { not: hidden }] }),
    /except Domain and names below it: names hidden/,
  ],
  ['another shape', doc({ any: [tag, { ...hidden, field: 'name' }] }), /names hidden/],
]
const config = (asset_selection: AssetSelectionDocument) =>
  ({
    id: 's1',
    name: 'Weekly',
    scan_type: 'single',
    scanner_name: 'nuclei',
    schedule_type: 'manual',
    status: 'active',
    targets: [],
    asset_selection,
  }) as unknown as ScanConfig

describe('a rule with a name the reader may not see', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    calls.update.mockResolvedValue({})
    calls.clone.mockResolvedValue({})
    calls.preview.mockResolvedValue({ matched: 0, sample: [] })
  })

  it.each(shapes)('the scan and the run say so: %s', async (_, rule, text) => {
    const scan = render(<ScanSelectionFacts config={config(rule)} />)
    expect(scan.container).toHaveTextContent(text)
    // The view is not a rule: nothing asks what it matches.
    await new Promise((r) => setTimeout(r, 600))
    expect(calls.preview).not.toHaveBeenCalled()
    expect(scan.container).not.toHaveTextContent(/match/i)
    scan.unmount()
    const run = render(
      <RunSelectionFacts run={{ selection: { rule, matched: 2 } } as unknown as ScanRun} />
    )
    expect(run.container).toHaveTextContent(text)
  })

  it('an empty value is not called hidden', () => {
    render(<ScanSelectionFacts config={config(doc({ ...tag, value: [] }))} />)
    expect(screen.getByTestId('scan-selection')).not.toHaveTextContent('names hidden')
  })

  it.each(shapes)('an edit of something else leaves the rule out: %s', async (_, rule) => {
    render(<EditScanDialog scanConfig={config(rule)} open onOpenChange={vi.fn()} />)
    await userEvent.click(screen.getByRole('button', { name: 'rename' }))
    await userEvent.click(screen.getByRole('button', { name: /save/i }))
    expect(calls.update).toHaveBeenCalledTimes(1)
    const sent = calls.update.mock.calls[0][0]
    expect(sent.name).toBe('Renamed')
    expect(sent).not.toHaveProperty('asset_selection')
    expect(JSON.stringify(sent)).not.toContain('value_hidden')
  })

  it.each(shapes)('the editor keeps the rule and says why: %s', (_, rule) => {
    const onChange = vi.fn()
    render(<AssetSelectionEditor value={rule} onChange={onChange} />)
    expect(screen.getByTestId('selection-other-shape')).toHaveTextContent(/outside your access/)
    expect(screen.queryByTestId('selection-editor')).toBeNull()
    expect(onChange).not.toHaveBeenCalled()
  })

  it('a clone sends the new name only', async () => {
    render(<CloneScanDialog scan={config(shapes[1][1])} open onOpenChange={vi.fn()} />)
    await userEvent.click(screen.getByTestId('form-dialog-submit'))
    expect(calls.clone.mock.calls).toEqual([[{ name: 'Weekly (Copy)' }]])
  })
})
