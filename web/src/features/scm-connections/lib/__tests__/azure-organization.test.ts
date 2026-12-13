import { describe, it, expect } from 'vitest'
import { azureOrganizationMissing, scmSyncBlockedReason } from '../azure-organization'

describe('azureOrganizationMissing', () => {
  it('needs an organization for Azure DevOps only', () => {
    expect(azureOrganizationMissing('azure_devops', '')).toBe(true)
    expect(azureOrganizationMissing('azure_devops', '  ')).toBe(true)
    expect(azureOrganizationMissing('azure_devops', undefined)).toBe(true)
    expect(azureOrganizationMissing('azure_devops', 'contoso')).toBe(false)
    expect(azureOrganizationMissing('github', '')).toBe(false)
    expect(azureOrganizationMissing('gitlab', undefined)).toBe(false)
  })
})

// UX-159: the connections table and the card offer Sync disabled, with the
// fix, while the connection is in Error or an Azure DevOps one has no
// organization; one shared rule decides both.
describe('scmSyncBlockedReason', () => {
  const t = (_k: string, fallback?: string) => fallback ?? ''
  it('blocks a connection in Error and an Azure DevOps one without organization', () => {
    expect(scmSyncBlockedReason({ status: 'error', provider: 'github' } as never, t)).toMatch(
      /Fix it in Edit connection/
    )
    expect(
      scmSyncBlockedReason({ status: 'connected', provider: 'azure_devops' } as never, t)
    ).toMatch(/Azure DevOps organization/)
  })
  it('lets a working connection sync', () => {
    expect(
      scmSyncBlockedReason(
        { status: 'connected', provider: 'azure_devops', scmOrganization: 'example' } as never,
        t
      )
    ).toBeUndefined()
    expect(
      scmSyncBlockedReason({ status: 'connected', provider: 'github' } as never, t)
    ).toBeUndefined()
  })
})
