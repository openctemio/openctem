import { describe, expect, it } from 'vitest'
import { parseDurationSeconds } from './duration-input'

describe('parseDurationSeconds', () => {
  // The value typed is the value kept: "2h" is two hours, never ten (UX-099).
  const table: [string, number | null][] = [
    ['2h', 7200],
    ['2H', 7200],
    ['2 h', 7200],
    ['1h', 3600],
    ['90m', 5400],
    ['90 min', 5400],
    ['1h 30m', 5400],
    ['1h30m', 5400],
    ['1.5h', 5400],
    ['1,5h', 5400],
    ['45s', 45],
    ['1d', 86400],
    ['1 day', 86400],
    ['1d 2h', 93600],
    ['2 hours', 7200],
    ['2 giờ', 7200],
    ['30 phút', 1800],
    ['3600', 3600],
    ['60', 60],
    ['', null],
    ['  ', null],
    ['abc', null],
    ['h', null],
    ['2x', null],
    ['2h abc', null],
    ['-1h', null],
    ['1h -30m', null],
    ['1e3', null],
  ]
  it.each(table)('%j reads as %j', (text, seconds) => {
    expect(parseDurationSeconds(text)).toBe(seconds)
  })
})
