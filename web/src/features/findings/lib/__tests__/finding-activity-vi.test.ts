import { describe, expect, it } from 'vitest'
import { translate, type TranslateVars } from '@/lib/i18n'
import { vi as viDict } from '@/lib/i18n/dictionaries/vi'
import { describeFindingEvent, toFindingActivityItems } from '../finding-activity-items'
import type { Activity } from '../../types'

const tVi = (key: string, fallback?: string, vars?: TranslateVars) =>
  translate(viDict, key, fallback, vars, 'vi')

const at = '2026-05-10T10:00:00Z'
const jamie = { id: 'u1', name: 'Jamie', email: 'j@x.test', role: 'analyst' as const }

function act(activityType: string, extra: Partial<Activity> = {}): Activity {
  return {
    id: `a-${activityType}`,
    type: 'status_changed',
    actor: jamie,
    metadata: { activityType },
    createdAt: at,
    ...extra,
  } as Activity
}

// Every event the formatter words itself (the others show the API's content).
const EVENTS: Activity[] = [
  act('created'),
  act('scan_detected', { metadata: { activityType: 'scan_detected', scanName: 'nightly' } }),
  act('status_changed', { previousValue: 'confirmed', newValue: 'in_progress' }),
  act('auto_resolved'),
  act('auto_reopened'),
  act('reopened'),
  act('severity_changed', { previousValue: 'low', newValue: 'medium' }),
  act('assigned', { metadata: { activityType: 'assigned', assigneeName: 'Jamie' } }),
  act('unassigned'),
  act('reviewer_set', { metadata: { activityType: 'reviewer_set', reviewer_name: 'Jamie' } }),
  act('reviewer_cleared'),
  act('sla_warning'),
  act('sla_breach'),
  act('linked', { metadata: { activityType: 'linked', ticket_key: 'OPS-1' } }),
  act('unlinked'),
  act('duplicate_marked'),
  act('issue_linked'),
  act('issue_unlinked'),
  act('false_positive_marked'),
  act('evidence_added'),
  act('verified'),
  act('ai_triage_requested'),
  act('ai_triage', { metadata: { activityType: 'ai_triage', severity: 'high' } }),
  act('ai_triage_failed'),
  act('comment_deleted'),
  act('metadata_updated', {
    metadata: {
      activityType: 'metadata_updated',
      field: 'score_replaced',
      old_cvss_score: 5,
      new_cvss_score: 7.5,
    },
  }),
  act('metadata_updated', {
    metadata: { activityType: 'metadata_updated', field: 'merged_details' },
  }),
  act('metadata_updated', {
    metadata: { activityType: 'metadata_updated', field: 'classification' },
  }),
]

describe('finding activity in Vietnamese', () => {
  it('names the old and the new score a scanner replaced', () => {
    const replaced = EVENTS.find((a) => a.metadata?.field === 'score_replaced') as Activity
    expect(describeFindingEvent(replaced, tVi)?.summary).toBe('đã thay điểm CVSS 5 bằng 7.5')
    expect(describeFindingEvent(replaced)?.summary).toBe('replaced the CVSS score 5 with 7.5')
  })

  it('words every event from the catalog', () => {
    for (const a of EVENTS) {
      const en = describeFindingEvent(a)?.summary
      const vi = describeFindingEvent(a, tVi)?.summary
      expect(vi, String(a.metadata?.activityType)).toBeTruthy()
      expect(vi, String(a.metadata?.activityType)).not.toBe(en)
      expect(vi, String(a.metadata?.activityType)).not.toMatch(/findings\.activity\./)
    }
  })

  it('keeps names and translates the status and severity words', () => {
    const status = describeFindingEvent(EVENTS[2], tVi)?.summary
    expect(status).toBe(
      `đã đổi trạng thái ${tVi('findings.status.confirmed')} → ${tVi('findings.status.in_progress')}`
    )
    expect(describeFindingEvent(EVENTS[6], tVi)?.summary).toBe('đã đổi mức độ Thấp → Trung bình')
    expect(describeFindingEvent(EVENTS[1], tVi)?.summary).toContain('(nightly)')
  })

  it('a scanner that recorded the finding is the actor, the verb is translated', () => {
    const items = toFindingActivityItems(
      [{ id: 'c', type: 'created', actor: 'system', content: 'Recorded by nuclei', createdAt: at }],
      undefined,
      { t: tVi }
    )
    expect(items[0]).toMatchObject({
      kind: 'event',
      actor: { name: 'nuclei' },
      summary: 'đã ghi nhận phát hiện này',
    })
  })

  it('says that a merge ended a hold or brought one along', () => {
    const merged = (hold?: string) =>
      act('duplicate_marked', {
        metadata: { activityType: 'duplicate_marked', merged_from: 'f-2', hold },
        reason: 'asset_merge',
      })
    expect(describeFindingEvent(merged('ended'))).toMatchObject({
      summary: 'merged a duplicate into it',
      detail: 'No longer held for a check: the duplicate already counted as open.',
    })
    expect(describeFindingEvent(merged('taken_over'), tVi)?.detail).toBe(
      'Giữ lại để kiểm tra vì phát hiện trùng lặp đang được giữ.'
    )
    expect(describeFindingEvent(merged())?.detail).toBe('Two records of the same asset were merged')
  })

  it('names the tags that were added and removed', () => {
    const tags = (m: Record<string, unknown>) =>
      act('metadata_updated', {
        metadata: { activityType: 'metadata_updated', field: 'tags', ...m },
      })
    const both = tags({ added: ['pci', '<b>'], added_count: 2, removed: ['old'], removed_count: 3 })
    expect(describeFindingEvent(both)?.summary).toBe(
      'changed the tags: added pci, <b>; removed old, +2'
    )
    expect(describeFindingEvent(both, tVi)?.summary).toBe('đã đổi thẻ: thêm pci, <b>; gỡ old, +2')
    expect(describeFindingEvent(tags({ added: ['a'], removed: [] }))?.summary).toBe('added tags: a')
    expect(describeFindingEvent(tags({ added: [], removed: ['a'] }))?.summary).toBe(
      'removed tags: a'
    )
    expect(describeFindingEvent(act('metadata_updated'))?.summary).toBe('updated its details')
  })

  it('stays English without a translator', () => {
    expect(describeFindingEvent(act('created'))?.summary).toBe('recorded this finding')
  })
})
