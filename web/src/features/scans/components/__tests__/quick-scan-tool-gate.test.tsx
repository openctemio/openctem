import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { QuickScanDialog } from '../quick-scan-dialog'

// A quick scan starts at once. With no online sensor that has the scanner it
// can only be refused (NO_SENSOR_FOR_TOOL), so Start is disabled with the
// reason in plain words before any press (UX-081), not a toast after it.
const quickScan = vi.fn()
vi.mock('@/lib/api/scan-workflow-hooks', () => ({
  useQuickScan: () => ({ trigger: quickScan }),
  invalidateScanRunsCache: vi.fn(),
  invalidateScanManagementStatsCache: vi.fn(),
}))
vi.mock('@/lib/api/scan-hooks', () => ({
  useSaveQuickScan: () => ({ trigger: vi.fn(), isMutating: false }),
  invalidateScanConfigsCache: vi.fn(),
}))
vi.mock('@/lib/api/tool-hooks', () => ({
  useTools: () => ({
    data: { items: [{ id: 't1', name: 'nuclei', display_name: 'Nuclei', is_active: true }] },
    isLoading: false,
  }),
  useToolAvailability: () => ({
    data: {
      items: [
        {
          name: 'nuclei',
          status: 'no_sensor',
          in_catalog: true,
          sensors_total: 0,
          sensors_online: 0,
          sensors_excluded: 0,
          sensors: [],
          tool: { display_name: 'Nuclei' },
        },
      ],
    },
  }),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('../target-picker/selection-summary', () => ({ SelectionSummary: () => null }))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', name: 'ORG' } }),
}))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}
Element.prototype.hasPointerCapture ??= () => false
Element.prototype.scrollIntoView ??= () => {}

describe('QuickScanDialog with no sensor for the scanner', () => {
  it('disables Start and says why, using the tool name people read', async () => {
    render(<QuickScanDialog open onOpenChange={vi.fn()} />)
    await userEvent.type(screen.getByLabelText('Targets'), 'example.com')
    await userEvent.click(screen.getByLabelText('Scanner'))
    await userEvent.click(await screen.findByRole('option', { name: /Nuclei/ }))

    expect(screen.getByRole('button', { name: /Start scan/ })).toBeDisabled()
    const reason = await screen.findByText(/No sensor has Nuclei\. A quick scan starts at once/)
    expect(reason).toBeInTheDocument()
    expect(quickScan).not.toHaveBeenCalled()
  })
})
