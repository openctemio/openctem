import { describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('../api/use-ci', () => ({
  useSaveGatePolicy: () => ({ trigger: vi.fn(), isMutating: false }),
  useDeleteGatePolicy: () => ({ trigger: vi.fn(), isMutating: false }),
  useGatePolicies: () => ({ data: [], isLoading: false }),
}))
vi.mock('@/features/threat-model/hooks/use-threat-model-refs', () => ({
  useAssetNameMap: () => new Map(),
}))
vi.mock('../components/ci-repository-picker', () => ({ CIRepositoryPicker: () => null }))

import { PolicyDialog } from '../components/ci-gate-settings'
import type { CIGatePolicy } from '../types'

const POLICY = {
  id: 'p-1',
  scope_type: 'tenant',
  mode: 'enforce',
  fail_on_severity: 'high',
  new_findings_only: true,
  fail_on_kev: true,
} as CIGatePolicy

describe('gate policy dialog', () => {
  it('says the EPSS range under the field when Save is off for it', () => {
    render(<PolicyDialog policy={POLICY} overrideCounts={{}} onClose={vi.fn()} onSaved={vi.fn()} />)
    const save = screen.getByRole('button', { name: 'Save' })
    expect(save).toBeEnabled()
    expect(screen.queryByText('EPSS must be between 0 and 1')).not.toBeInTheDocument()

    fireEvent.change(screen.getByLabelText('EPSS threshold (0 to 1, optional)'), {
      target: { value: '2' },
    })
    expect(save).toBeDisabled()
    // Not only a red outline: the reason is on the page.
    expect(screen.getByText('EPSS must be between 0 and 1')).toBeInTheDocument()

    fireEvent.change(screen.getByLabelText('EPSS threshold (0 to 1, optional)'), {
      target: { value: '0.2' },
    })
    expect(save).toBeEnabled()
    expect(screen.queryByText('EPSS must be between 0 and 1')).not.toBeInTheDocument()
  })
})
