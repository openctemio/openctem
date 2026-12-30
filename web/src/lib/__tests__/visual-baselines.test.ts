import { existsSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

// The pictures the visual run compares against (e2e/visual/key-pages.visual.ts).
// A page or size without a committed picture is never compared: the run writes
// one and passes, so a change to that page's look goes unseen.
const PAGES = [
  'dashboard',
  'findings',
  'vulnerabilities',
  'components',
  'assets',
  'scans',
  'remediation-tasks',
  'my-work',
  'settings',
]
const SIZES = ['1440-light', '1440-dark', '390-light', '390-dark']

const DIR = join(__dirname, '../../../e2e/visual/__screenshots__')

describe('visual baselines', () => {
  const expected = PAGES.flatMap((page) => SIZES.map((size) => `${page}-${size}.png`))

  it('has a committed picture of every key page at every size', () => {
    expect(expected.filter((file) => !existsSync(join(DIR, file)))).toEqual([])
  })

  it('keeps no picture the visual run no longer takes', () => {
    const committed = existsSync(DIR) ? readdirSync(DIR) : []
    expect(committed.filter((file) => !expected.includes(file))).toEqual([])
  })
})
