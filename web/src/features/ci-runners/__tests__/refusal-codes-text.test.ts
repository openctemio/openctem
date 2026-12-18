import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import en from '@/lib/i18n/dictionaries/en/scans.json'
import vi from '@/lib/i18n/dictionaries/vi/scans.json'

/**
 * Every refusal code the server records for a refused CI job has a reason
 * and a fix sentence in both languages, so the console never shows a raw
 * code (repository_pending_approval once did). The codes are read from the
 * server's source: the Refuse* constants and the Refusal literals.
 */
const SERVER = join(__dirname, '../../../../../server')
const DIRS = ['pkg/domain/cirun', 'internal/app/cirun']

function serverRefusalCodes(): string[] {
  const codes = new Set<string>()
  for (const dir of DIRS) {
    for (const f of readdirSync(join(SERVER, dir))) {
      if (!f.endsWith('.go') || f.endsWith('_test.go')) continue
      const src = readFileSync(join(SERVER, dir, f), 'utf8')
      for (const m of src.matchAll(/\bRefuse[A-Z][A-Za-z]*\s*=\s*"([a-z_]+)"/g)) codes.add(m[1])
      for (const m of src.matchAll(/Refusal\{\{?Code:\s*"([a-z_]+)"/g)) codes.add(m[1])
    }
  }
  return [...codes].sort()
}

describe('CI refusal codes', () => {
  const codes = serverRefusalCodes()

  it('reads the server codes', () => {
    expect(codes).toEqual(
      expect.arrayContaining([
        'repository_pending_approval',
        'repository_blocked',
        'ref_not_allowed',
      ])
    )
  })

  it.each([
    ['en', en as Record<string, string>],
    ['vi', vi as Record<string, string>],
  ])('every code has a reason and a fix in %s', (_lang, dict) => {
    const missing = codes.flatMap((c) =>
      [`scans.ci.refusal.${c}`, `scans.ci.refusal.${c}Fix`].filter((k) => !dict[k]?.trim())
    )
    expect(missing).toEqual([])
  })
})
