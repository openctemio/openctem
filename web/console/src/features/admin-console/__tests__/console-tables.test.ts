/**
 * Lists in the console are the shared DataTable, which turns into cards on a
 * phone. A hand-made table is cut off there, decision buttons included.
 */
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

const SRC = join(__dirname, '../../..')

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name)
    if (e.isDirectory()) return e.name === '__tests__' ? [] : sources(path)
    return e.name.endsWith('.tsx') ? [path] : []
  })
}

describe('console lists', () => {
  it('has no hand-made table', () => {
    const own = sources(SRC)
      .filter((f) => /<(table|Table)[\s>]/.test(readFileSync(f, 'utf8')))
      .map((f) => f.slice(SRC.length + 1))
    expect(own).toEqual([])
  })
})
