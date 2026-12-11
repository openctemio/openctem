import type { Integration } from '@/features/integrations'
import type { SCMConnection } from '@/features/repositories/types/repository.types'

// Helper to get scmOrganization from either Integration or SCMConnection
export function getScmOrganization(connection: Integration | SCMConnection): string {
  // SCMConnection uses camelCase
  if ('scmOrganization' in connection && connection.scmOrganization) {
    return connection.scmOrganization
  }
  // Integration uses scm_extension
  if ('scm_extension' in connection && connection.scm_extension?.scm_organization) {
    return connection.scm_extension.scm_organization
  }
  return ''
}

/**
 * Azure DevOps lists repositories inside one organization, so a connection to
 * it needs one; the other providers take it as an optional limit. The server
 * refuses a connection without it (and answers a sync of an older one with
 * the same fix); this says so beside the field before the round trip.
 */
export function azureOrganizationMissing(
  provider: string | undefined,
  organization: string | null | undefined
): boolean {
  return provider === 'azure_devops' && !(organization ?? '').trim()
}
