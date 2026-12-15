import { describe, expect, it } from 'vitest'
import { subjectText } from '../subject-text'

describe('subjectText', () => {
  it('lowers a plain capitalised word so it reads inside a sentence', () => {
    expect(subjectText('Programs')).toBe('programs')
    expect(subjectText('Asset groups')).toBe('asset groups')
  })
  it('keeps acronyms, product names and text already in lower case', () => {
    expect(subjectText('SLA compliance')).toBe('SLA compliance')
    expect(subjectText('GitHub connections')).toBe('GitHub connections')
    expect(subjectText('Jira projects')).toBe('Jira projects')
    expect(subjectText('the asset groups list')).toBe('the asset groups list')
  })
  it('keeps the name as the page shows it outside English', () => {
    // Vietnamese "Chung" (General) lowered reads "xem chung", another phrase.
    expect(subjectText('Chung', 'vi')).toBe('Chung')
    expect(subjectText('Programs', 'en')).toBe('programs')
  })
})
