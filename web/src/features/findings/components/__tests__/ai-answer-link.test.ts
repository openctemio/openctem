/** In the activity panel only the newest AI answer leads to the one on the page. */
import { expect, it, vi } from 'vitest'
import type { ActivityItem } from '@/features/activity/types'
import { linkNewestAIAnswer } from '../finding-activity'

const entry = (id: string, at: string, aiAnswer?: boolean) =>
  ({ kind: 'event', id, at, aiAnswer, summary: id }) as unknown as ActivityItem

it('links the newest AI answer and nothing else', () => {
  const open = vi.fn()
  const out = linkNewestAIAnswer(
    [
      entry('old answer', '2026-12-20T00:00:00Z', true),
      entry('new answer', '2026-12-25T00:00:00Z', true),
      entry('status', '2026-12-26T00:00:00Z'),
    ],
    open
  )
  expect(out.filter((i) => i.kind === 'event' && i.onOpen).map((i) => i.id)).toEqual(['new answer'])
})
