/**
 * Every link from the console to the documentation site (docs.openctem.io,
 * built from the openctemio/docs repository). Link to the docs only through
 * this module, with full literal URLs: CI (scripts/check_docs_links.py)
 * checks each one against the docs site, page and anchor, so a renamed page
 * or heading fails the build instead of sending users to a 404.
 *
 * Pages use pretty permalinks: `scanning/tools.md` is `/scanning/tools/`.
 *
 * The links name the default documentation site; components pass them
 * through `useDocsHref()` (src/context/brand-provider.tsx), which moves them
 * onto the brand's documentation site when one is configured.
 */

/** The docs site origin: docs links from the API must start with it. */
export const DOCS_ORIGIN = 'https://docs.openctem.io'

/** The documentation home (sidebar Help menu, About, command menu). */
export const DOCS_URL = 'https://docs.openctem.io'

export const DOCS = {
  ci: {
    guide: 'https://docs.openctem.io/scanning/ci-integration/',
    githubApp: 'https://docs.openctem.io/scanning/ci-integration/#github-app-permissions',
    gatePolicySettings: 'https://docs.openctem.io/scanning/ci-policies/#settings',
  },
  scanning: {
    scannerContent: 'https://docs.openctem.io/scanning/tools/#scanner-content',
  },
  sensors: {
    install: 'https://docs.openctem.io/install/',
    run: 'https://docs.openctem.io/sensors/run-the-sensor/',
    security: 'https://docs.openctem.io/sensors/security/',
    transportPlatform: 'https://docs.openctem.io/sensors/transport/#what-the-platform-offers',
  },
  pentest: {
    reportTemplates: 'https://docs.openctem.io/pentest/report-templates/',
  },
  validation: {
    overview: 'https://docs.openctem.io/user-guide/07-validation/#validation-overview',
  },
  operations: {
    vulnFeed: 'https://docs.openctem.io/operations/vulnerability-feed-setup/',
  },
  developers: {
    toolAuthoring: 'https://docs.openctem.io/developers/tool-authoring/',
  },
} as const

/** A docs link by its place in DOCS ("sensors.install"), for LearnMoreLink. */
type DocsLeaves<T, P extends string = ''> = {
  [K in keyof T & string]: T[K] extends string ? `${P}${K}` : DocsLeaves<T[K], `${P}${K}.`>
}[keyof T & string]
export type DocsTopic = DocsLeaves<typeof DOCS>

/** The URL of a DOCS entry. */
export function docsUrl(topic: DocsTopic): string {
  let node: unknown = DOCS
  for (const part of topic.split('.')) node = (node as Record<string, unknown>)[part]
  return node as string
}
