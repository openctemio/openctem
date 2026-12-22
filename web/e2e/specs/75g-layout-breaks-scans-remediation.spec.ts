import { layoutRoutes, remediationSheets } from '../helpers/layout-breaks'

/**
 * Layout breaks on the vulnerability, attack surface, scan and remediation
 * lists. The checks are in helpers/layout-breaks.ts; see
 * 75a-layout-breaks-lists.spec.ts for the split.
 */
layoutRoutes('Layout breaks: attack surface, scans, remediation', { tag: ['@phone', '@shell'] }, [
  '/exposures/vulnerabilities',
  '/exposures/vulnerabilities?tab=catalog',
  '/attack-surface/certificates',
  '/attack-surface/changes',
  '/vulnerabilities',
  '/scans',
  '/scans/runs',
  '/scans/workflows',
  '/scans/approvals',
  '/scans/lookup',
  '/attack-surface/exposures',
  '/attack-surface/technologies',
  '/remediation',
  '/remediation/tasks',
  '/campaigns',
  '/attack-surface/discovery',
])

remediationSheets({ tag: ['@phone', '@shell'] })
