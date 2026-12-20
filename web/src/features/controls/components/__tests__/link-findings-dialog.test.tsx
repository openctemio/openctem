import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const find = vi.hoisted(() => ({ calls: [] as unknown[] }))
vi.mock('@/features/findings/api/use-findings-api', () => ({
  useFindingsApi: (filters: unknown, cfg: unknown) => {
    find.calls.push([filters, cfg])
    return {
      isLoading: false,
      data: {
        data: [
          { id: 'f1', title: 'Weak TLS', message: 'm1', asset: { name: 'web-1' } },
          { id: 'f2', title: '', message: 'Open redirect', asset: { name: 'web-2' } },
        ],
      },
    }
  },
}))
vi.mock('@/hooks/use-search-query', () => ({ useSearchQuery: (s: string) => ({ term: s }) }))
const client = vi.hoisted(() => ({ post: vi.fn() }))
vi.mock('@/lib/api/client', () => ({ post: client.post }))
const toasts = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }))
vi.mock('sonner', () => ({ toast: toasts }))

import { LinkFindingsDialog } from '../link-findings-dialog'

beforeEach(() => {
  vi.clearAllMocks()
  find.calls = []
  client.post.mockResolvedValue(undefined)
})

describe('LinkFindingsDialog', () => {
  it('does not load findings while closed', () => {
    render(<LinkFindingsDialog control={null} onOpenChange={vi.fn()} />)
    expect(
      find.calls.every((c) => (c as [unknown, { enabled: boolean }])[1].enabled === false)
    ).toBe(true)
  })

  it('links the picked findings to the control', async () => {
    const onLinked = vi.fn()
    const onOpenChange = vi.fn()
    render(
      <LinkFindingsDialog
        control={{ id: 'c1', name: 'WAF' }}
        onOpenChange={onOpenChange}
        onLinked={onLinked}
      />
    )
    expect(screen.getByRole('button', { name: 'Link' })).toBeDisabled()
    await userEvent.click(screen.getByRole('checkbox', { name: 'Weak TLS' }))
    await userEvent.click(screen.getByRole('checkbox', { name: 'Open redirect' }))
    await userEvent.click(screen.getByRole('button', { name: 'Link' }))
    await waitFor(() =>
      expect(client.post).toHaveBeenCalledWith('/api/v1/compensating-controls/c1/findings', {
        finding_ids: ['f1', 'f2'],
      })
    )
    expect(onLinked).toHaveBeenCalled()
    expect(onOpenChange).toHaveBeenCalledWith(false)
  })

  it('keeps the dialog open and shows the error when the API refuses', async () => {
    client.post.mockRejectedValue(new Error('finding not found'))
    const onOpenChange = vi.fn()
    render(<LinkFindingsDialog control={{ id: 'c1', name: 'WAF' }} onOpenChange={onOpenChange} />)
    await userEvent.click(screen.getByRole('checkbox', { name: 'Weak TLS' }))
    await userEvent.click(screen.getByRole('button', { name: 'Link' }))
    await waitFor(() => expect(toasts.error).toHaveBeenCalled())
    expect(onOpenChange).not.toHaveBeenCalledWith(false)
  })
})
