/**
 * Guard: a person's initials come from one helper, `initials` in
 * src/lib/initials.ts (or `UserAvatar`, which uses it).
 *
 * Seven copies had drifted apart: the pentest campaign list drew "U" for every
 * name longer than ten letters, the campaign team showed three letters
 * ("NVA") where the rest of the app shows two, and copies split on one space
 * only and cut a letter in half for a name starting with a combining accent
 * (2026-12-03).
 */
import fs from 'node:fs'
import path from 'node:path'

import { describe, expect, it } from 'vitest'

import { initials } from '../initials'

const SRC_ROOT = path.resolve(__dirname, '../..')

function sourceFiles(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = path.join(dir, e.name)
    if (e.isDirectory())
      return e.name === 'node_modules' || e.name === '__tests__' ? [] : sourceFiles(p)
    return /\.tsx?$/.test(e.name) && !e.name.includes('.test.') ? [p] : []
  })
}

/** A local initials helper: `function initials(`, `const getInitials = (`. */
const OWN_HELPER = /\b(function\s+(get)?[Ii]nitials\s*\(|const\s+(get)?[Ii]nitials\s*=\s*\()/
/** Initials made by hand: words split on a space, each word's first letter. */
const HAND_MADE = /\.split\(\s*['"] ['"]\s*\)\s*\.map\(\s*\(?\s*\w+\s*\)?\s*=>\s*\w+\[0\]\s*\)/
/** A first letter as an avatar: `{name[0]}` or `{name?.[0]}` inside AvatarFallback. */
const FIRST_LETTER = /<AvatarFallback[^>]*>\s*\{[\w.?]+(\?\.)?\[0\]/

describe('initials', () => {
  const files = sourceFiles(SRC_ROOT)
    .map((f) => path.relative(SRC_ROOT, f).split(path.sep).join('/'))
    .filter((rel) => rel !== 'lib/initials.ts')

  it('are made by the shared helper only', () => {
    const offenders = files.filter((rel) => {
      const s = fs.readFileSync(path.join(SRC_ROOT, rel), 'utf8')
      return OWN_HELPER.test(s) || HAND_MADE.test(s) || FIRST_LETTER.test(s)
    })
    expect(offenders).toEqual([])
  })

  it('recognises the hand-made forms', () => {
    expect(OWN_HELPER.test('const getInitials = (name: string) => {')).toBe(true)
    expect(OWN_HELPER.test('function initials(name: string): string {')).toBe(true)
    expect(OWN_HELPER.test('export function actorInitials(actor) {')).toBe(false)
    expect(HAND_MADE.test(`name.split(' ').map((n) => n[0]).join('')`)).toBe(true)
    expect(FIRST_LETTER.test('<AvatarFallback>{finding.assigned_to_name[0]}')).toBe(true)
  })

  it('gives two letters for any length of name', () => {
    // The campaign list drew "U" for a name over ten letters.
    expect(initials('Maximilian Alexander-Hohenstein')).toBe('MA')
    expect(initials('Nguyễn Văn An')).toBe('NA')
    expect(initials('auditor@example.com')).toBe('A')
  })
})
