/** Facts about a ticketing connection, read from its integration row. */
import type { Integration } from '../types/integration.types'

/**
 * Whether the backend has a client for this integration's provider. Only Jira
 * does for ticketing; Linear and Asana rows can exist from before the API began
 * refusing them, and they never create or sync anything. The API reports this
 * as `supported`; the provider check covers an API that predates the field.
 */
export function isSupported(integration: Integration): boolean {
  return integration.supported ?? integration.provider === 'jira'
}

export function getTicketingConfig(integration: Integration): Record<string, unknown> {
  const cfg = integration.config as Record<string, unknown> | undefined
  return (cfg?.ticketing as Record<string, unknown> | undefined) ?? {}
}
