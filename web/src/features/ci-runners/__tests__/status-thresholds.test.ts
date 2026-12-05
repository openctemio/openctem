import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'

import en from '@/lib/i18n/dictionaries/en/scans.json'
import { PIPELINE_STATUS_META } from '../lib/pipeline'

/**
 * The thresholds the stale and archived descriptions state are the ones the
 * server computes the status with (server/pkg/domain/cirun/pipeline.go): a
 * changed constant fails here until the text is changed with it.
 */
const src = readFileSync(
  resolve(__dirname, '../../../../../server/pkg/domain/cirun/pipeline.go'),
  'utf8'
)

function days(name: string): number {
  const m = src.match(new RegExp(`${name}\\s*=\\s*(\\d+)\\s*\\*\\s*24\\s*\\*\\s*time\\.Hour`))
  if (!m) throw new Error(`${name} not found in pipeline.go`)
  return Number(m[1])
}

describe('pipeline status descriptions match the server thresholds', () => {
  const stale = [
    PIPELINE_STATUS_META.stale.description,
    (en as Record<string, string>)['scans.ci.status.stale.description'],
  ]
  const archived = [
    PIPELINE_STATUS_META.archived.description,
    (en as Record<string, string>)['scans.ci.status.archived.description'],
  ]

  it('stale states the minimum and maximum cadence', () => {
    for (const d of stale) {
      expect(d).toContain(`at least ${days('MinStaleAfter')}`)
      expect(d).toContain(`at most ${days('MaxStaleAfter')} days`)
    }
    expect(src).toMatch(/MissedScheduleCycles\s*=\s*2\b/)
    expect(src).toMatch(/scheduleGrace\s*=\s*time\.Hour/)
  })

  it('archived states the idle period and the archived repository', () => {
    expect(src).toContain('p.RepositoryArchivedAt != nil')
    for (const d of archived) {
      expect(d).toContain(`Idle for ${days('ArchiveAfter')} days`)
      expect(d).toContain('repository was archived')
    }
  })
})
