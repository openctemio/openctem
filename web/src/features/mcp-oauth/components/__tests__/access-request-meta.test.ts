/**
 * The line under an access request states only what can be true (UX-198): a
 * request showed "2,147,483,647 requests, in about 73 years" as a fact.
 */
import { describe, expect, it } from 'vitest'
import { translate, type Dictionary } from '@/lib/i18n'
import { en, vi } from '@/lib/i18n/dictionaries'
import { formatRelativePast } from '@/lib/format-date'
import { requestMeta } from '../access-requests-card'

const tr =
  (dict: Dictionary, locale: string) =>
  (key: string, fallback?: string, vars?: Record<string, string | number>) =>
    translate(dict, key, fallback, vars, locale)
const t = tr(en as Dictionary, 'en')

const hoursAgo = (h: number) => new Date(Date.now() - h * 3600_000).toISOString()
const yearsAhead = (y: number) => new Date(Date.now() + y * 365 * 86400_000).toISOString()

describe('requestMeta', () => {
  it('says who, how often and when for an ordinary request', () => {
    expect(
      requestMeta(t, { requester_name: 'Ann', request_count: 3, updated_at: hoursAgo(2) }, 'en')
    ).toBe('Requested by Ann, 3 requests, about 2 hours ago')
    expect(
      requestMeta(t, { requester_name: '', request_count: 1, updated_at: hoursAgo(2) }, 'en')
    ).toBe('Requested by a former member, 1 request, about 2 hours ago')
  })

  it('does not print an impossible count as a figure', () => {
    const line = requestMeta(
      t,
      { requester_name: 'Ann', request_count: 2147483647, updated_at: hoursAgo(2) },
      'en'
    )
    expect(line).toBe('Requested by Ann, more than 999 requests, about 2 hours ago')
    expect(line).not.toMatch(/2,147|2147/)
  })

  it('leaves out a time that lies in the future', () => {
    const line = requestMeta(
      t,
      { requester_name: 'Ann', request_count: 1331, updated_at: yearsAhead(73) },
      'en'
    )
    expect(line).toBe('Requested by Ann, more than 999 requests')
    expect(line).not.toMatch(/\bin\b.*(year|month)/)
  })

  it('reads naturally in Vietnamese, with the time in Vietnamese', () => {
    expect(
      requestMeta(
        tr(vi as Dictionary, 'vi'),
        { requester_name: 'An', request_count: 2, updated_at: hoursAgo(2) },
        'vi'
      )
    ).toBe('Yêu cầu bởi An, 2 lượt, khoảng 2 giờ trước')
  })
})

describe('formatRelativePast', () => {
  it('answers null for a future time and reads small clock drift as now', () => {
    expect(formatRelativePast(yearsAhead(1), 'en')).toBeNull()
    expect(formatRelativePast(new Date(Date.now() + 60_000), 'en')).toBe('less than a minute ago')
    expect(formatRelativePast(null, 'en')).toBeNull()
    expect(formatRelativePast('not a date', 'en')).toBeNull()
  })
})
