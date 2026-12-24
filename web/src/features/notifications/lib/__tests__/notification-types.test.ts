import { describe, it, expect } from 'vitest'
import en from '@/lib/i18n/dictionaries/en/notificationTypes.json'
import vi from '@/lib/i18n/dictionaries/vi/notificationTypes.json'
import { NOTIFICATION_TYPES, NOTIFICATION_TYPE_LABELS } from '../notification-types'

describe('NOTIFICATION_TYPES', () => {
  it('does not offer a preference for a notification nothing sends yet', () => {
    const ids = NOTIFICATION_TYPES.map((t) => t.id)
    expect(ids).not.toContain('finding_mention')
    expect(NOTIFICATION_TYPE_LABELS.finding_mention).toBeUndefined()
  })

  it('lets a person switch off notices about their remediation tasks', () => {
    expect(NOTIFICATION_TYPE_LABELS.remediation_task).toBe('My remediation tasks')
    expect(en['notificationTypes.remediation_task.name']).toBe('My remediation tasks')
    expect(vi['notificationTypes.remediation_task.name']).toBe('Công việc khắc phục của tôi')
  })

  it('lists each type once, with a sentence-case name and at most a one-line hint', () => {
    const ids = NOTIFICATION_TYPES.map((t) => t.id)
    expect(new Set(ids).size).toBe(ids.length)
    for (const t of NOTIFICATION_TYPES) {
      expect(t.name.length).toBeGreaterThan(0)
      const [, ...rest] = t.name.split(' ')
      for (const w of rest)
        expect(w === w.toLowerCase() || /^[A-Z]{2,}$/.test(w), t.name).toBe(true)
      if (t.description) expect(t.description.split(' ').length, t.id).toBeLessThanOrEqual(12)
    }
  })
})
