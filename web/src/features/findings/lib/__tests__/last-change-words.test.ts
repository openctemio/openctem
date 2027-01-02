import { describe, expect, it } from 'vitest'
import { lastChangeWords } from '../finding-activity-items'

const by = { kind: 'person' as const, name: 'Sam Rivera' }
const at = '2027-01-01T08:00:00Z'

describe('lastChangeWords', () => {
  it('says the move of a status in the words of the history', () => {
    const words = lastChangeWords({ at, by, what: 'status_changed', from: 'new', to: 'confirmed' })
    expect(words).toBe('changed status New → Confirmed')
  })

  it.each([
    ['comment_added', 'added a comment'],
    ['comment_updated', 'edited a comment'],
    ['tracker_comment', 'copied a comment from the ticket'],
    ['tracker_status_changed', 'moved the ticket'],
    ['retest_requested', 'asked for a retest'],
    ['retest_completed', 'finished a retest'],
    ['a_type_of_a_newer_server', 'changed this finding'],
  ])('words %s without the details of the entry', (what, expected) => {
    expect(lastChangeWords({ at, by, what })).toBe(expected)
  })
})
