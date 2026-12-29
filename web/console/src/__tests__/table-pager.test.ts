/**
 * Governance: a console table never turns its pager off. The shared table cuts
 * its rows into pages either way and hides the pager by itself when every row
 * is on screen, so `showPagination={false}` only ever takes rows away: sensor
 * 26 of 230 could not be reached by any control.
 */
import { describe, it, expect } from 'vitest'
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'

const SRC = join(__dirname, '..')

function* tsxFiles(dir: string): Generator<string> {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name)
    if (name === '__tests__' || name === 'node_modules') continue
    if (statSync(p).isDirectory()) yield* tsxFiles(p)
    else if (name.endsWith('.tsx')) yield p
  }
}

describe('console tables', () => {
  it('no table turns its pager off', () => {
    const offenders: string[] = []
    for (const file of tsxFiles(SRC)) {
      if (/\bshowPagination=\{(?!true\b)/.test(readFileSync(file, 'utf8'))) {
        offenders.push(relative(SRC, file))
      }
    }
    expect(offenders).toEqual([])
  })
})
