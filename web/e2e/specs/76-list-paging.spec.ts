/**
 * Every list with the shared table and pager opens its second page (or takes
 * another page size) and its last page without a refused request or an error
 * notice. Same lists as the header stability gate (helpers/list-toolbar-stability.ts).
 */
import { test } from '../fixtures/authenticated-page'
import { pagesLoad } from '../helpers/list-toolbar-stability'

test.describe(
  'List paging',
  { tag: ['@findings', '@assets', '@scans', '@vulnerabilities'] },
  () => {
    for (const route of [
      '/findings',
      '/assets',
      '/scans',
      '/vulnerabilities',
      '/emerging-threats',
      '/attack-surface/exposures',
      '/attack-surface/technologies',
      '/attack-surface/certificates',
      '/sensors',
      '/scans/runs',
      '/credentials',
      '/scans/workflows',
    ] as const)
      pagesLoad(route)
  }
)
