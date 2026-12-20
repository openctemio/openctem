import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it, expect } from 'vitest'

// The repository Settings tab once showed scan switches and branch patterns
// that were never saved. They must not come back until an API persists them.
describe('repository settings tab', () => {
  const src = readFileSync(join(__dirname, '../components/repository-workspace.tsx'), 'utf8')

  it('has no switches for settings that are not saved', () => {
    expect(src).not.toMatch(/components\/ui\/switch/)
    expect(src).not.toMatch(/settings\.(autoScan|scanOnPush|scanOnPr|branchPatterns)/)
  })

  it('shows the CI/CD summary card', () => {
    expect(src).toMatch(/<CIRepositorySummaryCard repositoryAssetId=\{repository\.id\}/)
  })
})
