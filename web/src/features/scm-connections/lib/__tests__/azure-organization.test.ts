import { describe, it, expect } from 'vitest'
import { azureOrganizationMissing } from '../azure-organization'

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
