/**
 * Reviewed exceptions of the literal UI text finder: words that are the same in
 * every language (brand and product names, standard acronyms, units). A string
 * made only of these is not screen text that needs a Vietnamese value. Keep the
 * list short; real sentences never go here (use `i18n-ok: <reason>` on the line
 * for a one-off such as a code sample).
 */
export const ALLOWED_PHRASES: readonly string[] = [
  // Brand and product names
  'GitHub',
  'GitLab',
  'Bitbucket',
  'Azure DevOps',
  'Docker Hub',
  'Docker',
  'Kubernetes',
  'Jira',
  'Slack',
  'Teams',
  'Telegram',
  'Splunk',
  'Okta',
  'Entra ID',
  'Google',
  'Microsoft',
  'Amazon',
  'AWS',
  'OpenCTEM',
  'Tenable.sc',
  'Nuclei',
  // Standards and acronyms read the same everywhere
  'CVSS',
  'CVE',
  'CWE',
  'EPSS',
  'KEV',
  'SBOM',
  'SAML',
  'OIDC',
  'SSO',
  'SCIM',
  'JSON',
  'CSV',
  'SARIF',
  'API',
  'URL',
  'DNS',
  'TLS',
  'SSH',
  'CIDR',
  'IPv4',
  'IPv6',
  'OK',
  'Ctrl',
  'Cmd',
  'Enter',
  'Shift',
  'Esc',
  // Units
  'KB',
  'MB',
  'GB',
  'TB',
  'ms',
]

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
const ALLOWED_RE = new RegExp(
  `(?<![\\p{L}\\p{N}])(?:${[...ALLOWED_PHRASES]
    .sort((a, b) => b.length - a.length)
    .map(escape)
    .join('|')})(?![\\p{L}\\p{N}])`,
  'gu'
)

/** The text with every reviewed phrase removed. */
export const withoutAllowed = (s: string) => s.replace(ALLOWED_RE, ' ')

/**
 * English tables that were read and proven to reach the screen only through
 * t(key, english) (file#TABLE: how). The finder proves what it can by itself;
 * these are the flows it cannot follow (a closure, a twin key function, a helper
 * that takes the translator). A stale entry fails the ratchet test.
 */
export const PROVEN_FALLBACK_TABLES: Readonly<Record<string, string>> = {
  'components/layout/breadcrumb-labels.ts#PATH_LABELS':
    'breadcrumb-nav renders t(breadcrumbLabelKey, label); a path with no key shows no table text',
  'components/layout/breadcrumb-labels.ts#FALLBACK_LABELS':
    'same: nav.crumb.<segment> is the key whenever the table has the segment',
  'components/layout/breadcrumb-labels.ts#RECORD_LABELS':
    'breadcrumb-nav renders t(recordLabelKey(parent), recordLabel(parent))',
  'features/my-work/components/my-work-page.tsx#TAB_LABELS':
    'only used as t(`myWork.tabs.${tab}`, TAB_LABELS[tab])',
  'features/auth/components/password-token-form.tsx#PASSWORD_TOKEN_COPY':
    'useModeCopy hands every field to t(`auth.passwordToken.<mode>.<field>`, english)',
  'features/findings/components/detail/source-data-section.tsx#SYSTEM_LABEL':
    'knownLabel(t, group, table, id) translates every table value',
  'features/findings/components/detail/source-data-section.tsx#VEX_LABEL': 'same: knownLabel',
  'features/findings/components/detail/source-data-section.tsx#DETECTION_LABEL': 'same: knownLabel',
  'features/assets/lib/inventory-facets.ts#ATTRIBUTION_FILTER_LABELS':
    'valueLabel(key, table) is t(`assets.facets.value.<key>.<v>`, table[v])',
  'features/assets/lib/inventory-facets.ts#DATA_CLASSIFICATION_LABELS': 'same: valueLabel',
  'features/assets/lib/inventory-facets.ts#ENVIRONMENT_LABELS': 'same: valueLabel',
  'features/sensors/lib/pairing.ts#PAIRING_NOT_FOUND_MESSAGE':
    'pick(key, english) translates when the caller passes a translator, and the caller does',
  'features/sensors/lib/pairing.ts#INVALID_RANGES_MESSAGE': 'same: pick',
  'features/sensors/components/sensor-install-flow.tsx#STEPS':
    'StepList and installStepLabel pass every title and text through t(key, english)',
  'features/sensors/components/sensor-install-snippets.tsx#FORMATS':
    'a format with a labelKey is shown through t(labelKey); the others are product names (docker run, Compose, Helm, Env) shown as they are',
}

/**
 * Files whose findings of one kind were read and are not shown as written
 * (file#kind: how the screen text is made). A stale entry fails the ratchet test.
 */
export const PROVEN_TRANSLATED_KINDS: Readonly<Record<string, string>> = {
  'features/auth/schemas/auth.schema.ts#validation':
    'AUTH_VALIDATION_KEYS maps each message to a catalog key; the forms translate with translatingResolver',
  'components/layout/breadcrumb-labels.ts#return':
    'recordLabel is read together with recordLabelKey: breadcrumb-nav shows t(key, label)',
}
