import { describe, it, expect } from 'vitest'

import { toFindingActivityItems } from '../finding-activity-items'
import type { Activity } from '../../types'
import type { ApiFindingComment } from '../../api/finding-api.types'

const jamie = { id: 'u1', name: 'Jamie', email: 'j@x.test', role: 'analyst' as const }

const activities: Activity[] = [
  {
    id: 'a-created',
    type: 'created',
    actor: 'system',
    content: 'Recorded by Trivy',
    createdAt: '2026-05-10T10:00:00Z',
  },
  {
    id: 'a-status',
    type: 'status_changed',
    actor: jamie,
    previousValue: 'confirmed',
    newValue: 'in_progress',
    reason: 'Picked up in sprint 12',
    metadata: { activityType: 'status_changed' },
    createdAt: '2026-05-11T10:00:00Z',
  },
  {
    id: 'a-sla',
    type: 'status_changed',
    actor: 'system',
    metadata: { activityType: 'sla_breach' },
    createdAt: '2026-05-12T10:00:00Z',
  },
  {
    id: 'a-comment',
    type: 'comment',
    actor: jamie,
    content: 'old text',
    metadata: { activityType: 'comment_added', comment_id: 'c1' },
    createdAt: '2026-05-11T11:00:00Z',
  },
]

const comments: ApiFindingComment[] = [
  {
    id: 'c1',
    finding_id: 'f1',
    author_id: 'u1',
    author_name: 'Jamie',
    content: 'current text',
    is_status_change: false,
    created_at: '2026-05-11T11:00:00Z',
    updated_at: '2026-05-11T12:00:00Z',
    is_internal: true,
    reactions: [{ emoji: '👀', count: 1, reacted_by_me: true, sample_users: [{ name: 'Jamie' }] }],
  },
  {
    id: 'c2',
    finding_id: 'f1',
    author_id: 'u1',
    content: 'Status changed from new to confirmed',
    is_status_change: true,
    created_at: '2026-05-11T09:00:00Z',
  },
]

describe('toFindingActivityItems', () => {
  it('words events without the actor and names the scanner that recorded it', () => {
    const items = toFindingActivityItems(activities, comments)
    const byId = Object.fromEntries(items.map((i) => [i.id, i]))
    expect(byId['a-created']).toMatchObject({
      actor: { name: 'Trivy' },
      summary: 'recorded this finding',
    })
    expect(byId['a-status']).toMatchObject({
      summary: 'changed status Confirmed → In progress',
      detail: 'Picked up in sprint 12',
    })
    expect(byId['a-sla']).toMatchObject({ summary: 'recorded an SLA breach', tone: 'destructive' })
  })

  it('takes comments from the comment list, once, with Internal, edited and reactions', () => {
    const items = toFindingActivityItems(activities, comments)
    const cs = items.filter((i) => i.kind === 'comment')
    expect(cs).toHaveLength(1)
    expect(cs[0]).toMatchObject({
      commentId: 'c1',
      body: 'current text',
      internal: true,
      editedAt: '2026-05-11T12:00:00Z',
      reactions: [{ emoji: '👀', count: 1, reactedByMe: true, sampleUsers: [{ name: 'Jamie' }] }],
    })
  })

  it('falls back to the activity rows when the comment list is unavailable', () => {
    const cs = toFindingActivityItems(activities, undefined).filter((i) => i.kind === 'comment')
    expect(cs).toHaveLength(1)
    expect(cs[0]).toMatchObject({ commentId: 'c1', body: 'old text' })
  })
})

describe('pentest comment visibility in the feed', () => {
  const acts: Activity[] = [
    {
      id: 'a1',
      type: 'comment',
      actor: jamie,
      content: 'drafted',
      via: { kind: 'connected', name: 'Desktop assistant' },
      metadata: { activityType: 'comment_added', comment_id: 'c1' },
      createdAt: '2026-05-11T11:00:00Z',
    },
  ]
  const comments = [
    {
      id: 'c1',
      finding_id: 'f',
      author_id: 'u1',
      content: 'drafted',
      is_status_change: false,
      created_at: '2026-05-11T11:00:00Z',
      visibility: 'team',
    },
    {
      id: 'c2',
      finding_id: 'f',
      author_id: 'u1',
      content: 'shared',
      is_status_change: false,
      created_at: '2026-05-11T12:00:00Z',
      visibility: 'client',
    },
  ] as ApiFindingComment[]

  it('labels each comment team or client on a pentest finding, with the AI client', () => {
    const out = toFindingActivityItems(acts, comments, { visibility: true })
    const byId = Object.fromEntries(
      out
        .filter((i) => i.kind === 'comment')
        .map((i) => [i.kind === 'comment' ? i.commentId : '', i])
    )
    expect(byId.c1).toMatchObject({
      visibility: 'team',
      actor: { via: { name: 'Desktop assistant' } },
    })
    expect(byId.c2).toMatchObject({ visibility: 'client' })
  })

  it('shows no visibility badge on other findings', () => {
    const out = toFindingActivityItems(acts, comments)
    for (const i of out) if (i.kind === 'comment') expect(i.visibility).toBeUndefined()
  })
})

describe('tracker history', () => {
  const tracker: Activity[] = [
    {
      id: 't-comment',
      type: 'comment',
      actor: 'system',
      content: 'Patched, token [REDACTED]',
      metadata: {
        activityType: 'tracker_comment',
        actorType: 'integration',
        provider: 'jira',
        issue_key: 'SEC-7',
        author_name: 'Dev One',
        posted_at: '2026-12-20T10:00:00Z',
      },
      createdAt: '2026-12-20T12:00:00Z',
    },
    {
      id: 't-status',
      type: 'status_changed',
      actor: 'system',
      metadata: {
        activityType: 'tracker_status_changed',
        actorType: 'integration',
        provider: 'jira',
        issue_key: 'SEC-7',
        from_status: 'To Do',
        to_status: 'In Progress',
        tracker_user: 'Lead Two',
      },
      createdAt: '2026-12-20T12:00:00Z',
    },
  ]

  it('shows a copied comment as a read-only card from Jira, even with the comment list loaded', () => {
    const items = toFindingActivityItems(tracker, [])
    const c = items.find((i) => i.id === 't-comment')
    expect(c).toMatchObject({
      kind: 'comment',
      body: 'Patched, token [REDACTED]',
      at: '2026-12-20T10:00:00Z',
      actor: { name: 'Dev One', kind: 'integration' },
      fromTracker: { name: 'Jira', issueKey: 'SEC-7' },
    })
    expect(c && 'commentId' in c ? c.commentId : undefined).toBeUndefined()
  })

  it('says when a move was made and which later move counts instead', () => {
    const move = (metadata: Record<string, unknown>) =>
      toFindingActivityItems(
        [
          {
            ...tracker[1],
            createdAt: '2026-12-20T12:02:00Z',
            metadata: { ...tracker[1].metadata, changed_at: '2026-12-20T11:59:00Z', ...metadata },
          },
        ],
        []
      )[0]
    expect(move({})).toMatchObject({
      actor: { name: 'Lead Two' },
      detail: expect.stringMatching(/^Moved in the tracker on .+\.$/),
    })
    expect(
      move({
        not_applied: 'later_move',
        later_own_move: true,
        later_status: 'Done',
        later_at: '2026-12-20T11:59:30Z',
      })
    ).toMatchObject({
      actor: { name: 'Lead Two', kind: 'integration' },
      detail: expect.stringMatching(
        /^Moved in the tracker on .+\. It does not count: OpenCTEM moved the ticket to Done later, on .+\.$/
      ),
    })
    // Our own move is not shown as the person whose token the connection uses.
    expect(move({ own_move: true })).toMatchObject({ actor: { name: 'OpenCTEM', kind: 'system' } })
  })

  it('words a tracker status move with the tracker user', () => {
    const ev = toFindingActivityItems(tracker, []).find((i) => i.id === 't-status')
    expect(ev).toMatchObject({
      kind: 'event',
      summary: 'moved Jira SEC-7 from To Do to In Progress',
      actor: { name: 'Lead Two', kind: 'integration' },
    })
  })
})

describe('a Jira issue deleted in Jira', () => {
  it('reads as deleted, not as a person unlinking it', () => {
    const items = toFindingActivityItems(
      [
        {
          id: 'a-deleted',
          type: 'status_changed',
          actor: 'system',
          metadata: { activityType: 'unlinked', ticket_key: 'SEC-12', reason: 'issue_deleted' },
          createdAt: '2026-05-13T10:00:00Z',
        },
      ],
      []
    )
    expect(JSON.stringify(items)).toContain('saw SEC-12 deleted in Jira')
  })
})

describe('a finding kept open', () => {
  it('says that a person kept it open, why, and who overruled or ended it', () => {
    const at = '2026-05-13T10:00:00Z'
    const actor = { id: 'u1', name: 'Lan', email: 'lan@example.com' } as Activity['actor']
    const entry = (id: string, metadata: Record<string, unknown>): Activity => ({
      id,
      type: 'status_changed',
      actor,
      metadata: { activityType: 'decision_review', actorType: 'user', ...metadata },
      createdAt: at,
    })
    const items = toFindingActivityItems(
      [
        entry('a', { event: 'kept_open', reason: 'wrong_asset', note: 'See the ticket' }),
        entry('b', { event: 'kept_open_ended' }),
        entry('c', { event: 'kept_open_out_of_scope' }),
        entry('d', { action: 'kept', note: 'Still a test key' }),
        entry('e', { event: 'kept_open_statement_fixed' }),
      ],
      []
    )
    const by = Object.fromEntries(items.map((i) => [i.id, i]))
    expect(by.a).toMatchObject({
      summary: 'kept it open',
      detail: 'Wrong asset. See the ticket',
      actor: { name: 'Lan', kind: 'user' },
    })
    expect(by.b).toMatchObject({ summary: 'stopped keeping it open' })
    expect(JSON.stringify(by.c)).toContain('taken out of scope')
    expect(JSON.stringify(by.e)).toContain('a person kept it open')
    expect(by.d).toMatchObject({
      summary: 'looked at the decision again and kept it',
      detail: 'Still a test key',
    })
  })
})
