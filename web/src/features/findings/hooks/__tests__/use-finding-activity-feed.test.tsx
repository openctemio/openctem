import { describe, it, expect, vi, beforeEach } from 'vitest'
import { act, renderHook } from '@testing-library/react'
import { SWRConfig } from 'swr'
import type { ReactNode } from 'react'
import type { ActivityCommentItem } from '@/features/activity/types'

const mockPost = vi.fn()
const mockPut = vi.fn()
const mockDel = vi.fn()
vi.mock('@/lib/api/client', () => ({
  get: vi.fn(async () => ({ data: [] })),
  post: (...a: unknown[]) => mockPost(...a),
  put: (...a: unknown[]) => mockPut(...a),
  del: (...a: unknown[]) => mockDel(...a),
}))

vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1' } }),
}))

const feed = vi.hoisted(() => ({ fetched: [] as unknown[], live: [] as unknown[] }))
vi.mock('../../api/use-finding-activities-api', () => ({
  firstActivitiesPageKey: (id: string) => `/api/v1/findings/${id}/activities?page=1&per_page=20`,
  mapActivity: vi.fn(),
  useFindingActivitiesInfinite: () => ({
    activities: feed.fetched,
    total: 0,
    isLoading: false,
    isLoadingMore: false,
    isReachingEnd: true,
    loadMore: vi.fn(),
    error: undefined,
    mutate: vi.fn(async () => undefined),
  }),
}))

vi.mock('../use-activity-stream', () => ({
  useActivityStream: () => ({
    realtimeActivities: feed.live,
    status: 'idle',
    clearActivities: vi.fn(),
  }),
}))

import { useFindingActivityFeed } from '../use-finding-activity-feed'

function wrapper({ children }: { children: ReactNode }) {
  return (
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{children}</SWRConfig>
  )
}

const item = { commentId: 'c1' } as ActivityCommentItem

describe('useFindingActivityFeed comment routes', () => {
  beforeEach(() => {
    mockPost.mockReset().mockResolvedValue({ data: [] })
    mockPut.mockReset().mockResolvedValue({})
    mockDel.mockReset().mockResolvedValue({ data: [] })
  })

  // A pentest finding's comments are edited, deleted and reacted to through
  // the pentest routes, open to every campaign member (clients included).
  it('uses the pentest routes on a pentest finding', async () => {
    const { result } = renderHook(
      () => useFindingActivityFeed('f1', { pentest: true, live: false }),
      { wrapper }
    )
    await act(async () => {
      await result.current.editComment(item, 'new text')
      await result.current.deleteComment(item)
      await result.current.toggleReaction(item, '👍', true)
      await result.current.toggleReaction(item, '👍', false)
    })
    expect(mockPut).toHaveBeenCalledWith('/api/v1/pentest/findings/f1/comments/c1', {
      content: 'new text',
    })
    expect(mockDel).toHaveBeenCalledWith('/api/v1/pentest/findings/f1/comments/c1')
    expect(mockPost).toHaveBeenCalledWith('/api/v1/pentest/findings/f1/comments/c1/reactions', {
      emoji: '👍',
    })
    expect(mockDel).toHaveBeenCalledWith(
      `/api/v1/pentest/findings/f1/comments/c1/reactions?emoji=${encodeURIComponent('👍')}`
    )
  })

  it('keeps the finding routes elsewhere', async () => {
    const { result } = renderHook(() => useFindingActivityFeed('f1', { live: false }), {
      wrapper,
    })
    await act(async () => {
      await result.current.editComment(item, 'new text')
      await result.current.deleteComment(item)
      await result.current.toggleReaction(item, '👍', true)
      await result.current.toggleReaction(item, '👍', false)
    })
    expect(mockPut).toHaveBeenCalledWith('/api/v1/findings/f1/comments/c1', { content: 'new text' })
    expect(mockDel).toHaveBeenCalledWith('/api/v1/findings/f1/comments/c1')
    expect(mockPost).toHaveBeenCalledWith('/api/v1/comments/c1/reactions', { emoji: '👍' })
    expect(mockDel).toHaveBeenCalledWith(
      `/api/v1/comments/c1/reactions/${encodeURIComponent('👍')}`
    )
  })
})

describe('a live entry', () => {
  const entry = (id: string, actor: unknown, over = {}) => ({
    id,
    type: 'status_changed',
    actor,
    newValue: 'in_progress',
    metadata: { activityType: 'status_changed' },
    createdAt: '2026-05-11T10:00:00Z',
    ...over,
  })
  const person = { id: 'u1', name: 'Le Ha', email: 'ha@example.com', role: 'analyst' }
  const shown = async () => {
    const { result } = renderHook(() => useFindingActivityFeed('f1'), { wrapper })
    await act(async () => {})
    return result.current
  }

  // The live event does not say whether an AI made the change for the person.
  it('of a person waits for the read that carries its label', async () => {
    feed.live = [entry('a1', person), entry('a2', 'system')]
    feed.fetched = []
    const before = await shown()
    expect(before.items.map((i) => i.id)).toEqual(['a2'])
    expect(before.total).toBe(1)
    feed.fetched = [entry('a1', person, { via: { kind: 'connected', name: 'Claude' } })]
    const after = await shown()
    expect(after.items.map((i) => i.id).sort()).toEqual(['a1', 'a2'])
    expect(after.items.find((i) => i.id === 'a1')?.actor.via?.name).toBe('Claude')
  })
})
