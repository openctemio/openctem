import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'

import words from '@/lib/i18n/dictionaries/en/mcp.json'

import { parseChange, type ChangeView } from '../lib/change-view'

// The examples of the server's own test (mcp_change_view_test.go): what one
// side accepts, the other shows.
const cases = JSON.parse(
  readFileSync(
    resolve(
      __dirname,
      '../../../../../server/internal/infra/http/handler/testdata/change_views.json'
    ),
    'utf8'
  )
) as { name: string; shown: boolean; view: ChangeView }[]

const t = (key: string, fallback?: string) =>
  (words as Record<string, string>)[key] ?? fallback ?? key

describe('parseChange', () => {
  it.each(cases)('$name: shown $shown', ({ shown, view }) => {
    const got = parseChange({ summary_code: 'mcp.change', summary_params: { view } }, t)
    expect(got !== null).toBe(shown)
  })
})
