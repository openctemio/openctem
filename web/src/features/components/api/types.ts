/**
 * Software components inventory API types (server/docs/rfcs/RFC-070-software-components-inventory.md).
 * A component is a package (one row per package URL identity); a version is
 * one version of it in use; a usage is one asset and manifest using a version.
 */

export interface SeverityCounts {
  critical: number
  high: number
  medium: number
  low: number
}

export type Relationship = 'direct' | 'transitive' | 'unknown'
export type DependencyScope = 'runtime' | 'development' | 'test' | 'optional' | 'build' | 'provided'

export interface ComponentPackage {
  id: string
  name: string
  namespace?: string
  ecosystem: string
  purl_type: string
  purl: string
  versions_in_use: number
  assets: number
  direct_links: number
  transitive_links: number
  /** Each open vulnerability once, of any severity. */
  open_vulnerabilities: number
  /** The same by worst severity; info is in none of the four. */
  vulnerabilities: SeverityCounts
  /** The findings behind them. */
  open_findings: number
  /** Open license findings, in none of the other figures. */
  license_violations: number
  kev: number
  fix_available: boolean
  licenses: string[]
  risk_score: number
  first_seen_at: string
  last_seen_at: string
}

export interface ComponentHealth {
  latest_version?: string
  deprecated: boolean
  eol_date?: string
}

export interface ComponentDetail extends ComponentPackage {
  global: boolean
  description?: string
  homepage?: string
  health: ComponentHealth | null
  /** Open findings on assets that no longer have the package; in none of the
   * other figures, so check it before saying that nothing is open. */
  not_in_use_findings: number
}

/** Which version fixes what is open in a package version. fixes,
 * other_version, no_known_fix, not_comparable and only_older add up to open. */
export interface UpgradeAdvice {
  /** Empty when no known fix can be advised. */
  version: string
  breaking: boolean
  /** The version fixes every open vulnerability. */
  complete: boolean
  open: number
  fixes: number
  other_version: number
  no_known_fix: number
  not_comparable: number
  only_older: number
  /** A higher version that fixes more. */
  complete_version?: string
  complete_breaking?: boolean
  complete_fixes?: number
}

export interface ComponentVersion {
  id: string
  version: string
  purl: string
  assets: number
  vulnerabilities: SeverityCounts
  kev: number
  fixed_versions: string[]
  upgrade?: UpgradeAdvice
  licenses: string[]
  first_seen_at: string
  last_seen_at: string
}

export interface ComponentUsage {
  id: string
  asset_id: string
  asset_name: string
  asset_type: string
  criticality: string
  component_id: string
  name: string
  ecosystem: string
  version_id: string
  version: string
  purl: string
  relationship: Relationship
  scope?: DependencyScope
  location?: string
  depth?: number
  channel?: string
  licenses: string[]
  open_findings: number
  first_seen_at: string
  last_seen_at: string
}

export interface ComponentVulnerability {
  /** Empty when the catalog does not know the vulnerability. */
  vulnerability_id: string
  cve_id: string
  /** The scanner's id when there is no CVE id. */
  advisory_id?: string
  title: string
  severity: string
  cvss_score?: number
  epss_score?: number
  in_cisa_kev: boolean
  fixed_versions: string[]
  affected_versions: string[]
  affected_assets_count: number
  open_finding_count: number
  not_in_use_findings: number
  total_finding_count: number
  vex_status?: string
  first_detected_at: string
  last_seen_at: string
}

export interface FacetValue {
  value: string
  count: number
}

export type ComponentFacets = Partial<
  Record<
    'ecosystem' | 'license' | 'severity' | 'kev' | 'has_fix' | 'relationship' | 'scope',
    FacetValue[]
  >
>

export interface ListResponse<T> {
  data: T[]
  total: number
  page: number
  per_page: number
  total_pages: number
}

export interface ComponentListResponse extends ListResponse<ComponentPackage> {
  facets?: ComponentFacets
}

export interface ComponentSummary {
  packages: number
  versions: number
  assets: number
  vulnerable_packages: number
  kev_packages: number
  fixable_packages: number
  outdated: number | null
  license_violations: number | null
}

export interface GraphNode {
  id: string
  component_id: string
  version_id: string
  name: string
  version: string
  purl: string
  ecosystem: string
  relationship: Relationship
  scope?: DependencyScope
  location?: string
  depth?: number
  vulnerabilities: SeverityCounts
  kev: boolean
}

export interface GraphEdge {
  from: string
  to: string
}

export interface DependencyGraph {
  nodes: GraphNode[]
  edges: GraphEdge[]
  truncated: boolean
}

export interface SbomIssue {
  ref: string
  name?: string
  reason: string
}

export interface SbomImportResult {
  dry_run: boolean
  format: 'cyclonedx' | 'spdx'
  spec_version: string
  components_total: number
  components_imported: number
  components_skipped: number
  direct: number
  transitive: number
  edges: number
  licenses_found: number
  ecosystems: FacetValue[]
  issues: SbomIssue[]
  diff?: { added: number; removed: number; unchanged: number }
  written?: {
    products_created: number
    versions_created: number
    links_written: number
    edges_written: number
    links_removed: number
  }
  /** When the file says it was made; null when it does not say. */
  observed_at?: string | null
  /** The file says itself that it names every package. */
  complete?: boolean
  /** Files left as they are because a newer list of them is known. */
  older?: {
    older_lists_skipped?: number
    older_list_packages?: number
    known_list_at?: string
  }
}

export type SbomFormat = 'cyclonedx' | 'spdx'

/** The list filters, as the URL and the API carry them (comma lists). */
export interface ComponentFilters {
  q?: string
  ecosystem?: string
  license?: string
  severity?: string
  kev?: string
  has_fix?: string
  has_vulnerabilities?: string
  relationship?: string
  scope?: string
  asset_id?: string
  owner_id?: string
}
