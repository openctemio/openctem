/**
 * The Activity sheet of a finding in Vietnamese: the composer, the filters, the
 * day separator, the live badge, the comment count, reactions, the empty states.
 * Every word that was once written into the components must come from the
 * catalog (reported on the Vietnamese console 2026-12-22).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { render } from '@testing-library/react'
import { ArrowRightLeft } from 'lucide-react'
import { I18nProvider } from '@/context/i18n-provider'

vi.mock('@/components/ui/markdown-editor', () => ({
  MarkdownPreview: ({ content }: { content: string }) => <div>{content}</div>,
}))
vi.mock('@/hooks/use-display-user', () => ({
  useDisplayUser: () => ({ id: 'u-me', name: 'Me Myself', email: 'me@example.test' }),
}))
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

import { EntityActivity } from '../entity-activity'
import { ActivityPanel } from '../activity-panel'
import type { ActivityItem } from '../../types'

// A fixed local noon, so "today" and "yesterday" do not depend on when the suite runs.
const NOON = new Date(2026, 11, 22, 12, 0, 0).getTime()
const fixtureNow = () => NOON
const ago = (min: number) => new Date(fixtureNow() - min * 60_000).toISOString()

const items: ActivityItem[] = [
  {
    kind: 'event',
    id: 'e1',
    at: ago(30),
    actor: { name: 'System', kind: 'system' },
    icon: ArrowRightLeft,
    summary: 'x',
  },
  {
    kind: 'comment',
    id: 'c1',
    commentId: 'cm1',
    at: ago(20),
    actor: { id: 'u-2', name: 'Jamie', kind: 'user' },
    body: 'ok',
    reactions: [{ emoji: '👀', count: 2, reactedByMe: false, sampleUsers: [{ name: 'An' }] }],
  },
]

/** Everything a person reads or hears: text, aria-label, title, placeholder. */
function everythingShown(root: HTMLElement): string {
  const parts = [root.textContent ?? '']
  root.querySelectorAll('[aria-label],[title],[placeholder]').forEach((el) => {
    for (const a of ['aria-label', 'title', 'placeholder']) {
      const v = el.getAttribute(a)
      if (v) parts.push(v)
    }
  })
  return parts.join('\n')
}

// Words that were literal in the components. A fixture name never matches.
const ENGLISH = [
  'Activity',
  'Write',
  'Preview',
  'Markdown supported',
  'Add a comment',
  'Internal',
  'Send',
  'Today',
  'Comments',
  'Changes',
  'comment',
  'Live',
  'Offline',
  'Show',
  'Reaction',
  'Composer',
]

describe('Activity sheet in Vietnamese', () => {
  afterEach(() => vi.useRealTimers())

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(NOON)
    window.history.replaceState(null, '', '/findings/f1?activity=open')
    window.localStorage.clear()
  })

  it('shows no English the components wrote themselves', () => {
    render(
      <I18nProvider locale="vi">
        <EntityActivity
          entityKey="finding:f1"
          subject="x"
          items={items}
          live="connected"
          composer={{ onSend: vi.fn(), allowInternal: true }}
          onToggleReaction={vi.fn()}
        />
      </I18nProvider>
    )
    const shown = everythingShown(document.body)
    const found = ENGLISH.filter((w) => new RegExp(`\\b${w}\\b`).test(shown))
    expect(found, shown).toEqual([])
    expect(shown).toContain('Hoạt động')
    expect(shown).toContain('Hôm nay')
    expect(shown).toContain('Hỗ trợ Markdown')
  })

  it.each([
    [true, 'Chưa có gì. Mở để bình luận.'],
    [false, 'Chưa có gì.'],
  ])('the closed trigger with nothing yet (composer: %s) is Vietnamese', (composer, text) => {
    window.history.replaceState(null, '', '/findings/f1')
    render(
      <I18nProvider locale="vi">
        <EntityActivity
          entityKey="finding:f2"
          subject="x"
          items={[]}
          composer={composer ? { onSend: vi.fn() } : undefined}
        />
      </I18nProvider>
    )
    const shown = everythingShown(document.body)
    expect(shown).toContain(text)
    expect(shown).not.toContain('Nothing yet')
  })

  it('names the empty views and the date in Vietnamese', () => {
    render(
      <I18nProvider locale="vi">
        <ActivityPanel
          open
          onOpenChange={vi.fn()}
          entityKey="finding:f1"
          subject="x"
          items={[]}
          composer={{ onSend: vi.fn() }}
          live="offline"
        />
      </I18nProvider>
    )
    const shown = everythingShown(document.body)
    expect(shown).toContain('Chưa có hoạt động')
    expect(shown).toContain('Viết bình luận')
    expect(shown).toContain('Ngoại tuyến')
    expect(shown).toContain('0 bình luận')
  })
})
