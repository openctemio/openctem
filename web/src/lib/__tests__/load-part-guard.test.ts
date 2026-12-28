/**
 * A part of a page that loads on demand can be missing in a tab left open
 * during an upgrade. Every `dynamic` and `lazy` goes through `loadPart`, which
 * keeps typed text and reloads at most once (src/lib/deployment-skew.ts).
 */
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'
import { expect, it } from 'vitest'

function sources(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name)
    if (statSync(full).isDirectory()) {
      if (name !== '__tests__' && name !== 'node_modules') sources(full, out)
    } else if (/\.tsx?$/.test(name) && !/\.test\.tsx?$/.test(name)) out.push(full)
  }
  return out
}

const CALL = /(?<![\w.])(?:dynamic|(?:React\.)?lazy)(?:<[^>]*>)?\(\s*(?!\))/g

it('every part loaded on demand goes through loadPart', () => {
  const bare: string[] = []
  let calls = 0
  for (const file of [
    ...sources(join(process.cwd(), 'src')),
    ...sources(join(process.cwd(), 'console/src')),
  ]) {
    const src = readFileSync(file, 'utf8')
    if (!/from 'next\/dynamic'|\blazy\b/.test(src)) continue
    for (const m of src.matchAll(CALL)) {
      calls++
      const body = src.slice(m.index, m.index + 400)
      if (!/^[^;]*?loadPart\(/.test(body)) bare.push(relative(process.cwd(), file))
    }
  }
  expect(calls).toBeGreaterThan(25)
  expect(bare).toEqual([])
})
