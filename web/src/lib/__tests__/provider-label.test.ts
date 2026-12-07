import { describe, expect, it } from 'vitest'
import { providerLabel } from '../provider-label'

describe('providerLabel', () => {
  it('names the products', () => {
    expect(providerLabel('azure_devops')).toBe('Azure DevOps')
    expect(providerLabel('teams')).toBe('Microsoft Teams')
    expect(providerLabel('jira')).toBe('Jira Cloud')
  })
  it('humanizes an id it does not know instead of printing it raw', () => {
    expect(providerLabel('new_chat_tool')).toBe('New chat tool')
    expect(providerLabel('new_chat_tool')).not.toContain('_')
  })
  it('is empty for nothing', () => {
    expect(providerLabel(undefined)).toBe('')
  })
})
