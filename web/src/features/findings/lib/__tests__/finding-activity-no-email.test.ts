import { describe, it, expect } from 'vitest'

import { findingActor, commentToItem } from '../finding-activity-items'
import { mapActivity } from '../../api/use-finding-activities-api'
import type { Activity } from '../../types'

const base: Activity = {
  id: 'a1',
  type: 'status_changed',
  actor: { id: 'u1', name: '', email: 'gone@example.org', role: 'analyst' },
  createdAt: '2026-10-28T10:00:00Z',
}

describe('no e-mail address on the timeline', () => {
  it('reads a former member for a person without a name', () => {
    expect(findingActor(base).name).toBe('Former member')
    expect(findingActor({ ...base, via: { kind: 'ai_agent', name: 'Claude' } }).name).toBe(
      'Former member'
    )
  })

  it('does the same for a comment', () => {
    const item = commentToItem({
      id: 'c1',
      finding_id: 'f1',
      author_id: 'u1',
      author_name: '',
      author_email: 'gone@example.org',
      content: 'x',
      is_internal: false,
      created_at: '2026-10-28T10:00:00Z',
      updated_at: '2026-10-28T10:00:00Z',
    } as unknown as Parameters<typeof commentToItem>[0])
    expect(item.actor.name).toBe('Former member')
  })

  it('does not carry the address out of the API answer', () => {
    const a = mapActivity({
      id: 'a1',
      activity_type: 'assigned',
      actor_type: 'user',
      actor_id: 'u1',
      actor_email: 'gone@example.org',
      changes: { assignee_email: 'other@example.org' },
      created_at: '2026-10-28T10:00:00Z',
    } as unknown as Parameters<typeof mapActivity>[0])
    expect(JSON.stringify(a)).not.toContain('@example.org')
  })
})
