import { MessageSquare } from 'lucide-react'
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

import { ActivityTrigger } from '../activity-trigger'
import type { ActivityItem } from '../../types'

const at = '2026-05-11T10:00:00Z'
const actor = { id: 'u1', name: 'Le Ha', kind: 'user' as const }
const comment: ActivityItem = { kind: 'comment', id: 'c1', at, actor, body: 'Checked again.' }
const event: ActivityItem = {
  kind: 'event',
  id: 'e1',
  at,
  actor,
  icon: MessageSquare,
  summary: 'changed severity',
}

describe('the summary of the latest activity on a page', () => {
  it.each([
    ['a comment', comment, 'Le Ha: Checked again.'],
    ['a change', event, 'Le Ha changed severity'],
  ])('%s has the full width, and its time stands on the line below', (_, item, words) => {
    render(<ActivityTrigger items={[item]} onOpen={vi.fn()} />)
    const card = screen.getByRole('button')
    const text = card.querySelector('[data-slot="clamped-text"]')!
    const time = card.querySelector('time')!
    expect(text).toHaveTextContent(words)
    expect(text.parentElement).not.toHaveClass('flex')
    expect(time.parentElement).toHaveClass('block')
    expect(text.nextElementSibling).toBe(time.parentElement)
  })
})
