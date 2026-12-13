import type { Integration } from '@/features/integrations'
import type { SCMConnection } from '@/features/repositories/types/repository.types'
import type { Translate } from '@/lib/api/error-message'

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

/**
 * Why Sync repositories cannot work for this connection right now, or
 * undefined when it can: a connection in Error (the provider refused the
 * token or its settings) or an Azure DevOps one without its organization fails
 * with the same sentence, so the action is offered disabled with the fix.
 * Shared by the connection card and the connections table.
 */
export function scmSyncBlockedReason(
  connection: (Integration | SCMConnection) & { status?: string; provider?: string },
  t: Translate
): string | undefined {
  if (connection.status === 'error') {
    return t(
      'scmConnections.card.syncBlockedError',
      'This connection has a problem. Fix it in Edit connection (the token or its settings), then sync.'
    )
  }
  if (azureOrganizationMissing(connection.provider, getScmOrganization(connection))) {
    return t(
      'scmConnections.card.syncBlockedOrganization',
      'Add the Azure DevOps organization in Edit connection first.'
    )
  }
  return undefined
}
