/**
 * Guard: the "copied" mark is never reset by a bare timer.
 *
 * `setTimeout(() => setCopied(false), 1500)` keeps running after the component
 * is gone. In a test run it fires when the window no longer exists and fails
 * the whole run with every test passed. Use `useCopied()`
 * (src/hooks/use-copied.ts), which clears the timer on unmount.
 */
import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

const WEB_ROOT = path.resolve(__dirname, '../../..')
const ROOTS = ['src', 'console/src']

/** A timer whose callback sets a "copied" state, in any of its spellings. */
const BARE_TIMER =
  /set(?:Timeout|Interval)\(\s*(?:async\s+)?(?:\(\s*\)\s*=>|function\s*\(\s*\))\s*\{?\s*(?:void\s+)?set\w*Copied\w*\s*\(/g

function sourceFiles(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = path.join(dir, e.name)
    if (e.isDirectory()) {
      return e.name === '__tests__' || e.name === 'generated' ? [] : sourceFiles(p)
    }
    return /\.(ts|tsx)$/.test(e.name) && !/\.test\.tsx?$/.test(e.name) ? [p] : []
  })
}

describe('copied timer guard', () => {
  it.each([
    'setTimeout(() => setCopied(false), 1500)',
    'window.setTimeout(() => setIsCopied(false), 2000)',
    'setTimeout(() => setCopiedId(null), 2000)',
    'setTimeout(() => {\n  setCopiedCode(false)\n}, 2000)',
    'setTimeout(function () {\n  setCopied(false)\n}, 2000)',
  ])('sees %j', (code) => {
    expect(code.match(BARE_TIMER)).not.toBeNull()
  })

  it('no source file resets a copied mark with its own timer', () => {
    const offenders = ROOTS.flatMap((root) => sourceFiles(path.join(WEB_ROOT, root))).flatMap(
      (file) => {
        const source = fs.readFileSync(file, 'utf8')
        return [...source.matchAll(BARE_TIMER)].map(
          (m) =>
            `${path.relative(WEB_ROOT, file)}:${source.slice(0, m.index).split('\n').length}`
        )
      }
    )
    expect(offenders, 'use useCopied() from @/hooks/use-copied').toEqual([])
  })
})
