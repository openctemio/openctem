import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

import { ActivityTrigger } from '@/features/activity/components/activity-trigger'
import {
  CollapsedEventsRow,
  CommentCard,
  EventRow,
} from '@/features/activity/components/activity-items'
import { buildFeedRows } from '@/features/activity/lib/activity-feed'
import { actorText } from '@/features/activity/lib/actor-text'
import type { ActivityCommentItem, ActivityEventItem } from '@/features/activity/types'
import { getDictionary, translate } from '@/lib/i18n'
import type { ApiVia } from '@/features/shared/lib/via'
import type { ApiFindingComment } from '../../api/finding-api.types'
import type { Activity } from '../../types'
import { toFindingActivityItems } from '../finding-activity-items'

const ha = { id: 'u1', name: 'Le Ha', email: 'ha@example.com', role: 'analyst' as const }
const claude: ApiVia = { id: 'l1', kind: 'connected', name: 'Claude', verified: false }
const t = (key: string, fallback?: string, vars?: Record<string, string | number>) =>
  translate(getDictionary('en'), key, fallback, vars)

function status(over: Partial<Activity> = {}): Activity {
  return {
    id: 'a1',
    type: 'status_changed',
    actor: ha,
    previousValue: 'confirmed',
    newValue: 'in_progress',
    metadata: { activityType: 'status_changed', actorType: 'user' },
    createdAt: '2026-05-11T10:00:00Z',
    ...over,
  }
}
const comment = (over: Partial<ApiFindingComment> = {}): ApiFindingComment => ({
  id: 'c1',
  finding_id: 'f1',
  author_id: 'u1',
  author_name: 'Le Ha',
  content: 'Checked again.',
  is_status_change: false,
  created_at: '2026-05-11T11:00:00Z',
  ...over,
})
const event = (a: Activity) => toFindingActivityItems([a], [])[0] as ActivityEventItem

describe('who did it, in the history of a finding', () => {
  it('a change an AI application made for a person says so', () => {
    render(<EventRow item={event(status({ via: claude }))} />)
    expect(screen.getByTestId('via-line').textContent).toBe(
      'Le Ha, via Claude, AI application, not verified'
    )
  })

  it("a person's own change has no mark", () => {
    render(<EventRow item={event(status())} />)
    expect(screen.queryByTestId('via-line')).toBeNull()
    expect(screen.queryByTestId('ai-badge')).toBeNull()
    expect(screen.getByText(/Le Ha/)).toBeInTheDocument()
  })

  it('no label in the answer: nothing is shown, whatever the old details say', () => {
    const a = status({
      metadata: {
        activityType: 'status_changed',
        actorType: 'user',
        client_name: 'Claude',
        via: claude,
      },
    })
    render(<EventRow item={event(a)} />)
    expect(screen.queryByText(/Claude/)).toBeNull()
  })

  const aiRow = (via: ApiVia) =>
    status({
      actor: 'ai',
      via,
      metadata: {
        activityType: 'status_changed',
        actorType: 'ai',
        ai: { ai_agent_name: 'Pentest', accountable: [{ name: 'AppSec' }] },
      },
    })

  it('an AI agent whose record names nobody is shown as itself, with who answers for it', () => {
    render(<EventRow item={event(aiRow({ kind: 'ai_agent', name: 'Pentest' }))} />)
    expect(screen.getByTestId('ai-badge')).toHaveTextContent('AI agent Pentest')
    expect(screen.getByTestId('ai-badge-accountable')).toHaveTextContent('Accountable: AppSec')
  })

  it('an AI agent whose record names a person shows the person first', () => {
    const via: ApiVia = { kind: 'ai_agent', name: 'Pentest', person: { id: 'u1', name: 'Le Ha' } }
    render(<EventRow item={event(aiRow(via))} />)
    expect(screen.getByTestId('via-line').textContent).toBe('Le Ha, via Pentest, AI agent')
  })

  it('an API key without an owner is the key, not an unknown person', () => {
    const a = status({
      actor: { ...ha, id: 'unknown', name: 'Unknown User', email: '' },
      via: { kind: 'api_key', name: 'nightly-import' },
    })
    render(<EventRow item={event(a)} />)
    expect(screen.getByTestId('via-line').textContent).toBe('API key nightly-import')
    expect(screen.queryByText(/Unknown/)).toBeNull()
  })

  it('a person whose account is gone is a former member', () => {
    const a = status({
      actor: { ...ha, id: 'unknown', name: 'Unknown User', email: '' },
      via: { ...claude, former_member: true },
    })
    render(<EventRow item={event(a)} />)
    expect(screen.getByTestId('via-line').textContent).toMatch(/^Former member, via Claude/)
  })
})

describe('who wrote a comment', () => {
  const card = (c: ApiFindingComment, acts: Activity[] = []) => {
    const item = toFindingActivityItems(acts, [c]).find((i) => i.kind === 'comment')
    render(<CommentCard item={item as ActivityCommentItem} />)
  }

  it('reads the label of the comment, and claims no confirmation', () => {
    card(comment({ via: claude }))
    expect(screen.getByTestId('via-line').textContent).toMatch(/^Le Ha, via Claude/)
    expect(
      screen.getByRole('article', { name: 'Comment by Le Ha, via Claude' })
    ).toBeInTheDocument()
    expect(document.body.innerHTML).not.toMatch(/after they confirmed/)
  })

  it('an older comment takes the label of its history entry', () => {
    const act = status({
      id: 'a2',
      type: 'comment',
      via: { kind: 'connected', name: 'Claude' },
      metadata: { activityType: 'comment_added', comment_id: 'c1' },
    })
    card(comment(), [act])
    expect(screen.getByTestId('via-line').textContent).toBe('Le Ha, via Claude, AI application')
  })
})

describe('the header of a comment with a long name', () => {
  const card = () => {
    const c = comment({ via: { ...claude, name: 'Desktop assistant of the platform team' } })
    const item = toFindingActivityItems([], [c])[0] as ActivityCommentItem
    render(<CommentCard item={item} onToggleReaction={vi.fn()} />)
    return screen.getByRole('article')
  }

  it('the time wraps under the name, not under the avatar', () => {
    const header = card().querySelector('header')!
    const [avatar, words] = Array.from(header.children)
    expect(header.children).toHaveLength(2)
    expect(avatar).toHaveTextContent('LH')
    expect(words).toContainElement(screen.getByTestId('via-line'))
    expect(words).toContainElement(header.querySelector('time'))
  })

  it('a long name without an application wraps too, it is not cut', () => {
    const name = 'someone-with-a-very-long-address@example.com'
    const item = toFindingActivityItems([], [comment({ author_name: name })])[0]
    render(<CommentCard item={item as ActivityCommentItem} />)
    expect(screen.getByText(name)).toHaveClass('break-words')
    expect(screen.getByText(name)).not.toHaveClass('truncate')
  })

  it('with a mouse the action bar stands above the text; on touch the header keeps room for it', () => {
    const article = card()
    const bar = article.querySelector('[data-slot="comment-actions"]')!
    expect(bar).toContainElement(screen.getByRole('button', { name: 'Add reaction' }))
    expect(bar).toHaveClass('[@media(hover:hover)]:bottom-full', '[@media(hover:hover)]:top-auto')
    expect(article.querySelector('header')).toHaveClass('pe-16', '[@media(hover:hover)]:pe-0')
  })
})

describe('the short forms name the AI in words', () => {
  const run = [1, 2, 3, 4, 5].map((n) =>
    event(status({ id: `a${n}`, via: claude, createdAt: `2026-05-11T10:0${n}:00Z` }))
  )

  it('a folded run', () => {
    const rows = buildFeedRows(run, { filter: 'all', actorText: (a) => actorText(t, a) })
    const folded = rows.find((r) => r.type === 'collapsed')
    if (folded?.type !== 'collapsed') throw new Error('the run did not fold')
    expect(folded.actors).toEqual(['Le Ha, via Claude'])
    render(<CollapsedEventsRow items={folded.items} actors={folded.actors} onExpand={vi.fn()} />)
    expect(screen.getByRole('button')).toHaveTextContent('5 changes by Le Ha, via Claude')
  })

  it('the summary on the page', () => {
    render(<ActivityTrigger items={run} unread={0} onOpen={vi.fn()} />)
    expect(screen.getByRole('button')).toHaveTextContent('Le Ha, via Claude')
  })
})
