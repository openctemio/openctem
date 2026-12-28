import { readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'

// The time and the curve of a popup come from the theme and are set by the
// shared parts only (server/docs/specs/popup-motion.md, R3).

const SRC = join(process.cwd(), 'src')
const SHARED = join('components', 'ui')

function files(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name)
    if (e.isDirectory()) return e.name === '__tests__' ? [] : files(path)
    return e.name.endsWith('.tsx') ? [path] : []
  })
}

/** A time or curve that waits for a popup's state, or stands on a popup's content. */
const BY_STATE = /data-\[state=(?:open|closed)\]:(?:animation-)?(?:duration|ease)-/
const ON_CONTENT =
  /<(?:Sheet|Drawer|Dialog|AlertDialog|Popover|DropdownMenu|DropdownMenuSub|Select|Tooltip)Content\b[^>]*\s(?:animation-)?(?:duration|ease)-/

describe('popup motion', () => {
  const all = files(SRC).map((path) => ({
    name: relative(SRC, path),
    text: readFileSync(path, 'utf8'),
  }))

  it('is set by no page', () => {
    const own = all
      .filter((f) => !f.name.startsWith(SHARED))
      .filter((f) => BY_STATE.test(f.text) || ON_CONTENT.test(f.text))
    expect(own.map((f) => f.name)).toEqual([])
  })

  it('is a token in the shared parts', () => {
    const numbers = all
      .filter((f) => f.name.startsWith(SHARED))
      .flatMap(
        (f) => f.text.match(/data-\[state=(?:open|closed)\]:(?:animation-)?duration-\d+/g) ?? []
      )
    expect(numbers).toEqual([])
  })
})
