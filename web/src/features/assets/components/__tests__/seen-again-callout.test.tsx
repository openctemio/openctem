import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'

const api = vi.hoisted(() => ({ post: vi.fn(), can: true }))
vi.mock('@/lib/api/client', () => ({ post: api.post }))
vi.mock('@/lib/permissions', async (original) => ({
  ...(await original<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: () => api.can }),
}))

import { SeenAgainCallout } from '../seen-again-callout'

beforeEach(() => {
  api.post.mockReset().mockResolvedValue({ updated: 1, failed: 0 })
  api.can = true
})

describe('SeenAgainCallout', () => {
  it('brings an archived asset back', async () => {
    const onDone = vi.fn()
    render(<SeenAgainCallout assetId="a1" reason="archived" onDone={onDone} />)
    fireEvent.click(screen.getByRole('button', { name: 'Bring back' }))
    await waitFor(() => expect(onDone).toHaveBeenCalled())
    expect(api.post).toHaveBeenCalledWith('/api/v1/assets/bulk/status', {
      asset_ids: ['a1'],
      status: 'active',
    })
  })

  it('keeps it hidden', async () => {
    const onDone = vi.fn()
    render(<SeenAgainCallout assetId="a1" reason="retired" onDone={onDone} />)
    fireEvent.click(screen.getByRole('button', { name: 'Keep retired' }))
    await waitFor(() => expect(onDone).toHaveBeenCalled())
    expect(api.post).toHaveBeenCalledWith('/api/v1/assets/bulk/keep-hidden', { asset_ids: ['a1'] })
  })

  it('leads a retired asset to the exclusions, which hold the reason', () => {
    render(
      <SeenAgainCallout
        assetId="a1"
        assetName="https://app.example.com/a?b"
        reason="retired"
        onDone={() => {}}
      />
    )
    expect(screen.queryByRole('button', { name: 'Bring back' })).not.toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Open exclusions' })).toHaveAttribute(
      'href',
      '/scope?view=out&q=https%3A%2F%2Fapp.example.com%2Fa%3Fb'
    )
  })

  it('asks nothing of a person who may not change assets', () => {
    api.can = false
    render(<SeenAgainCallout assetId="a1" reason="archived" onDone={() => {}} />)
    expect(screen.getByText('Archived, but seen again')).toBeInTheDocument()
    expect(screen.queryByRole('button')).not.toBeInTheDocument()
  })
})
