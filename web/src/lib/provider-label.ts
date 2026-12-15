import { humanizeIdentifier } from '@/lib/humanize-identifier'

/**
 * The one list of integration provider names (notification channels, source
 * control, ticketing, SIEM). A provider is shown by its product name, never by
 * its id ("azure_devops"); an id this list does not know yet is humanized
 * ("new_thing" -> "New thing") instead of printed raw.
 */
const PROVIDER_LABELS: Readonly<Record<string, string>> = {
  // Notification channels
  slack: 'Slack',
  teams: 'Microsoft Teams',
  telegram: 'Telegram',
  webhook: 'Webhook',
  email: 'Email',
  // Source control
  github: 'GitHub',
  gitlab: 'GitLab',
  bitbucket: 'Bitbucket',
  azure_devops: 'Azure DevOps',
  codecommit: 'AWS CodeCommit',
  local: 'Local',
  // Ticketing
  jira: 'Jira Cloud',
  linear: 'Linear',
  asana: 'Asana',
  servicenow: 'ServiceNow',
  // SIEM and logging
  splunk: 'Splunk',
  elastic: 'Elastic',
  sentinel: 'Microsoft Sentinel',
}

export function providerLabel(provider: string | null | undefined): string {
  if (!provider) return ''
  return PROVIDER_LABELS[provider] ?? humanizeIdentifier(provider)
}

export const SCM_LABELS: Readonly<Record<string, string>> = {
  github: PROVIDER_LABELS.github,
  gitlab: PROVIDER_LABELS.gitlab,
  bitbucket: PROVIDER_LABELS.bitbucket,
  azure_devops: PROVIDER_LABELS.azure_devops,
  codecommit: PROVIDER_LABELS.codecommit,
  local: PROVIDER_LABELS.local,
}
