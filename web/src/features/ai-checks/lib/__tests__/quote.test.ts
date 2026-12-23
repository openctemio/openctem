import { describe, expect, it } from 'vitest'

import { markQuote } from '../quote'

describe('markQuote', () => {
  const text = 'a = 1\nids := "open"\nb = 2'

  it('splits the text around the quote', () => {
    const start = text.indexOf('ids')
    const quote = 'ids := "open"'
    expect(markQuote(text, { quote, start, end: start + quote.length })).toEqual({
      before: 'a = 1\n',
      marked: quote,
      after: '\nb = 2',
    })
  })

  it('counts characters, so a mark after an emoji or an accent is not shifted', () => {
    const t = '😀 mật khẩu: xyz'
    const quote = 'xyz'
    const start = [...t].join('').indexOf(quote) - 1 // one character, two UTF-16 units
    expect(markQuote(t, { quote, start, end: start + 3 })?.marked).toBe('xyz')
  })

  it.each([
    ['no place', { quote: 'ids', start: null, end: null }],
    ['another text at that place', { quote: 'ids', start: 0, end: 3 }],
    ['beyond the end', { quote: 'ids', start: 900, end: 903 }],
    ['before the start', { quote: 'ids', start: -3, end: 0 }],
    ['end before start', { quote: 'ids', start: 9, end: 6 }],
    ['an empty quote', { quote: '', start: 3, end: 3 }],
  ])('marks nothing with %s', (_, reason) => {
    expect(markQuote(text, reason)).toBeNull()
  })

  it('never searches for the quote itself: the server says where it is', () => {
    expect(markQuote('x x', { quote: 'x', start: null, end: null })).toBeNull()
  })
})
