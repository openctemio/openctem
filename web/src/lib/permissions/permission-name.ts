/**
 * The one map from a permission code ("dashboards:org:view") to plain words
 * ("View organization dashboards"). Every place that names a permission to a
 * person (no-access notices, blocked-move reasons, role editors) goes through
 * `permissionName`; the raw code is for the API and logs, never for the screen.
 *
 * A code is `module[:part...]:action`. The action becomes the verb, the rest
 * the thing. Names that read badly when built that way are listed in
 * RESOURCE_NAMES; any other code still gets a readable name from the same
 * rule, so a permission added later is never shown raw.
 */

type Translate = (key: string, fallback?: string) => string

const VERBS: Record<string, string> = {
  read: 'View',
  view: 'View',
  write: 'Change',
  update: 'Change',
  delete: 'Delete',
  manage: 'Manage',
  approve: 'Approve',
  assign: 'Assign',
  export: 'Export',
  import: 'Import',
  install: 'Install',
  publish: 'Publish',
  reveal: 'Reveal',
  triage: 'Triage',
  trigger: 'Start',
  execute: 'Run',
  override: 'Override',
  invite: 'Invite',
  pair: 'Pair',
  revoke: 'Revoke',
  retire: 'Retire',
  share: 'Share',
  verify: 'Verify',
  widen: 'Widen the grant of',
  narrow: 'Narrow the grant of',
  comment: 'Comment on',
  bulk_update: 'Change in bulk',
  fix_apply: 'Apply fixes to',
  members: 'Manage members of',
  assets: 'Manage assets of',
  policy: 'Set the policy of',
  status: 'Change the status of',
  severity: 'Change the severity of',
}

/** Things whose words do not follow from the code segments. */
const RESOURCE_NAMES: Record<string, string> = {
  dashboard: 'the dashboard',
  'dashboards:org': 'organization dashboards',
  settings: 'organization settings',
  'settings:sla': 'SLA policies',
  audit: 'the audit log',
  ctem: 'the program',
  'ctem:cycles': 'program cycles',
  'ctem:priority_rules': 'priority rules',
  'ctem:verification_checklists': 'verification checklists',
  attack_surface: 'the attack surface',
  'attack_surface:scope': 'attack surface scope',
  'attack_surface:scope:exclusions': 'scope exclusions',
  'attack_surface:paths': 'attack paths',
  'ai:runs': 'AI check',
  'ai:work': 'work for AI agents',
  'ai:knowledge': 'AI knowledge',
  'ai:settings': 'AI settings',
  'ai:access': 'AI access',
  'ai:connections': 'AI connections',
  scm: 'source control connections',
  'integrations:scm': 'source control connections',
  'integrations:api_keys': 'API keys',
  'integrations:notifications': 'notification channels',
  'scans:ci': 'CI scanning',
  'scans:ci:runs': 'CI runs',
  'scans:secret_store': 'stored scan secrets',
  'findings:exposures': 'exposures',
  'findings:vulnerabilities': 'vulnerabilities',
  'findings:suppressions': 'suppression rules',
  'findings:retest_checks': 'retest checks',
  'findings:views': 'saved finding views',
  'findings:sources': 'finding sources',
  'team:groups': 'groups',
  'team:members': 'members',
  'team:roles': 'roles',
  'team:assignment_rules': 'assignment rules',
  team: 'the team',
  service_accounts: 'service accounts',
  threat_intel: 'threat intelligence',
  'assets:components': 'software components',
  'assets:groups': 'asset groups',
  'scans:sources': 'scan sources',
  'scans:windows': 'scan windows',
  'scans:tenant_tools': "the organization's scan tools",
  'sensors:egress': 'sensor egress rules',
  'sensors:zones': 'scan zones',
  'sensors:commands': 'sensor commands',
  'sensors:grant': 'sensor grants',
  'compliance:mappings': 'compliance mappings',
  'compliance:assessments': 'compliance assessments',
  'compliance:frameworks': 'compliance frameworks',
}

function words(segment: string): string {
  return segment.replace(/[_-]+/g, ' ').trim()
}

/**
 * Whole codes that read badly built from verb and thing: the organization's
 * settings pages are guarded by `team:update`, which a person knows as
 * managing the organization's settings, not changing "the team".
 */
const CODE_NAMES: Record<string, string> = {
  'team:update': 'Manage organization settings',
  'ai:work:assign': 'Give findings to AI',
  'ai:work:assign_own': 'Give work to their own AI app',
  'ai:runs:read': 'See what AI read and what it cost',
  'ai:knowledge:read': 'Read AI knowledge',
  'ai:knowledge:manage': 'Add and approve AI knowledge',
  'ai:settings:read': 'See AI settings',
  'ai:settings:limit': 'Pause AI and lower its limits',
  'ai:access:manage': 'Choose who can use AI',
  'ai:connections:manage': "See and end people's AI connections",
  'findings:credentials:read': 'See leaked accounts',
  'findings:credentials:write': 'Handle leaked accounts',
  'findings:credentials:reveal': 'Show leaked passwords',
}

/** Plain-words name of one permission code. */
export function permissionName(code: string, t?: Translate): string {
  const tr: Translate = t ?? ((_k, fallback) => fallback ?? '')
  const whole = CODE_NAMES[code]
  if (whole) return tr(`common.permission.code.${code.replace(/:/g, '.')}`, whole)
  const parts = code.split(':').filter(Boolean)
  if (parts.length === 0) return code
  if (parts.length === 1) return words(parts[0])
  const action = parts[parts.length - 1]
  const prefix = parts.slice(0, -1)
  const key = prefix.join(':')
  // The thing is translated like the verb, or a Vietnamese sentence ends in
  // English ("Xem priority rules"); a code added later falls back to its words.
  const thing = tr(
    `common.permission.thing.${prefix.join('.')}`,
    RESOURCE_NAMES[key] ?? words(prefix.join(' '))
  )
  const verbFallback = VERBS[action]
  if (!verbFallback) {
    // An action we have not listed: "<action> <thing>", still plain.
    const verb = tr(`common.permission.verb.${action}`, words(action))
    return `${verb.charAt(0).toUpperCase()}${verb.slice(1)} ${thing}`
  }
  const verb = tr(`common.permission.verb.${action}`, verbFallback)
  return `${verb} ${thing}`
}

/** Names of several codes, joined for a sentence. */
export function permissionNames(codes: string[], t?: Translate): string[] {
  return codes.map((c) => permissionName(c, t))
}
