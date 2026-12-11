import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { CIOverrideDialog } from '../components/ci-override-dialog'

const pipelines = [
  // Stored without a repository name: the asset's own name must show.
  { id: 'p1', repository: '', repository_asset_id: 'asset-1' },
  { id: 'p2', repository: 'org/named', repository_asset_id: 'asset-2' },
]

vi.mock('../api/use-ci', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../api/use-ci')>()),
  useCIPipelines: () => ({ data: { data: pipelines }, isLoading: false }),
  useCreateGateOverride: () => ({ trigger: vi.fn(), isMutating: false }),
}))

vi.mock('@/features/threat-model/hooks/use-threat-model-refs', () => ({
  useAssetNameMap: () => ({
    nameFor: (id: string) => (id === 'asset-1' ? 'seedfull-repository-0' : id),
  }),
}))

vi.mock('@/hooks/use-search-query', () => ({ useSearchQuery: (v: string) => ({ term: v }) }))

describe('CIOverrideDialog', () => {
  it('lists repositories by name, also when the pipeline stored none', async () => {
    render(<CIOverrideDialog open onOpenChange={vi.fn()} />)
    await userEvent.type(screen.getByPlaceholderText(/search repositories/i), 'seed')
    const list = screen.getByTestId('ci-repository-choices')
    expect(list.textContent).toContain('seedfull-repository-0')
    expect(list.textContent).toContain('org/named')
    for (const b of list.querySelectorAll('button'))
      expect((b.textContent ?? '').trim()).not.toBe('')
  })

  it('says beside each field what is wrong, so the greyed button is not the only sign', async () => {
    render(<CIOverrideDialog open onOpenChange={vi.fn()} initialAssetId="asset-2" />)
    await userEvent.type(screen.getByLabelText('Commit'), 'abc123')
    await userEvent.type(screen.getByLabelText('Reason'), 'short')
    const hours = screen.getByLabelText(/Hours/)
    await userEvent.clear(hours)
    await userEvent.type(hours, '200')
    await userEvent.tab()
    expect(screen.getByText(/full commit id/i)).toBeTruthy()
    expect(screen.getByText(/at least 10 characters\.$/i)).toBeTruthy()
    expect(screen.getByText(/from 1 to 168/i)).toBeTruthy()
    expect(
      (screen.getByRole('button', { name: 'Override the gate' }) as HTMLButtonElement).disabled
    ).toBe(true)
  })
})
