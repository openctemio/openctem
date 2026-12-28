/**
 * A list endpoint gives 100 rows at most and lowers a larger `per_page`
 * without saying so. A page that asks for more and trusts the answer leaves
 * rows out and counts wrong. Read such a list with `useRegisterPages`, or add
 * the file here after checking that the endpoint's own maximum, in its
 * handler, its service and its query, is that high.
 */
import { describe, it, expect } from 'vitest'
import { readFileSync, readdirSync } from 'node:fs'
import { join, relative } from 'node:path'

const SRC = join(process.cwd(), 'src')
const PAGE_MAX = 100

/** File and size asked for, each checked against the endpoint. */
const CHECKED: Record<string, number> = {
  // GET /tenants/{tenant}/members
  'features/organization/components/offboard-member-dialog.tsx': 500,
  'features/remediation-hub/api/use-owner-names.ts': 500,
  'features/access-control/components/role-detail-sheet.tsx': 500,
  // GET /threat-intel/iocs
  'features/threat-intel/components/iocs-panel.tsx': 200,
}

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name)
    if (e.isDirectory()) return e.name === '__tests__' ? [] : sources(path)
    return /\.tsx?$/.test(e.name) && !/\.test\.tsx?$/.test(e.name) ? [path] : []
  })
}

/** Sizes written as a number: `per_page: 200`, `per_page=200`, `perPage: 200`, `limit: 200`. */
function asks(text: string): number[] {
  return [...text.matchAll(/\b(?:per_page|perPage|limit)(?:: ?|=)(\d+)\b(?! ?\*)/g)]
    .map((m) => Number(m[1]))
    .filter((n) => n > PAGE_MAX)
}

describe('page sizes the web asks for', () => {
  it('reads the size from each way it is written', () => {
    expect(asks('{ per_page: 200 } `?per_page=300` { perPage: 400 } { limit: 500 }')).toEqual([
      200, 300, 400, 500,
    ])
    expect(asks('{ per_page: 100 } { limit: 110 * MiB }')).toEqual([])
  })

  it('stay within what the endpoint gives', () => {
    const wrong = sources(SRC).flatMap((path) => {
      const file = relative(SRC, path)
      return asks(readFileSync(path, 'utf8'))
        .filter((n) => n > (CHECKED[file] ?? PAGE_MAX))
        .map((n) => `${file} asks for ${n}`)
    })
    expect(wrong).toEqual([])
  })
})
