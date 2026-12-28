/**
 * Asset Types
 *
 * Type definitions for assets in the security platform
 */

import type { AssetValues } from '../lib/asset-conflict'
import type { Status } from '@/features/shared/types'
import type { CriticalityLevel } from '@/lib/criticality'
import { SCM_LABELS } from '@/lib/provider-label'
import {
  LEGACY_ASSET_CATEGORY_LABELS,
  type AssetPropertyKey,
  type LegacyAssetCategory,
} from '@/features/asset-types/registry.generated'
import type { RiskRequest } from '../lib/risk-impact'

/**
 * Asset Type Categories (CTEM-aligned)
 *
 * External Attack Surface: domain, certificate, ip_address
 * Applications: website, api, mobile_app
 * Cloud: cloud_account, compute, storage, serverless
 * Infrastructure: host, container, database, network
 * Code & CI/CD: repository (unified asset type for git repos)
 *
 * Legacy types (deprecated, kept for backwards compatibility):
 * - service: Use specific service detection instead
 * - cloud: Use cloud_account, compute, storage, or serverless
 * - credential: Moved to Identities module
 * - mobile: Use mobile_app instead
 */
export type AssetType =
  // ─── Core Types (15) ───
  | 'domain'
  | 'subdomain'
  | 'certificate'
  | 'ip_address'
  | 'application' // websites, web apps, APIs, mobile apps
  | 'host' // servers, VMs, compute, serverless
  | 'container'
  | 'kubernetes' // clusters, namespaces, workloads
  | 'network' // firewalls, load balancers, switches, routers, VPCs, subnets
  | 'service' // network services, open ports, discovered URLs
  | 'cloud_account'
  | 'storage' // S3, GCS, container registries
  | 'database' // all DB engines, data stores
  | 'repository'
  | 'identity' // IAM users, roles, service accounts
  | 'unclassified'
  // ─── Legacy Types (backward compat — still accepted by API) ───
  | 'website'
  | 'web_application'
  | 'api'
  | 'mobile_app'
  | 'endpoint'
  | 'compute'
  | 'serverless'
  | 'container_registry'
  | 'vpc'
  | 'subnet'
  | 'firewall'
  | 'load_balancer'
  | 'kubernetes_cluster'
  | 'kubernetes_namespace'
  | 'data_store'
  | 's3_bucket'
  | 'iam_user'
  | 'iam_role'
  | 'service_account'
  | 'http_service'
  | 'open_port'
  | 'discovered_url'
  // Legacy types (deprecated - kept for backwards compatibility)
  | 'service' // @deprecated - Use application instead
  | 'credential' // @deprecated - Moved to Identities module
  | 'mobile' // @deprecated - Use mobile_app instead

/**
 * Asset Scope - Ownership/location perspective
 * Indicates who owns or manages the asset
 */
export type AssetScope =
  | 'internal' // Company-owned internal infrastructure
  | 'external' // Internet-facing company assets
  | 'cloud' // Cloud-hosted resources (AWS, GCP, Azure)
  | 'partner' // Partner/affiliate managed assets
  | 'vendor' // Third-party vendor systems
  | 'shadow' // Unknown/shadow IT assets

export const ASSET_SCOPE_LABELS: Record<AssetScope, string> = {
  internal: 'Internal',
  external: 'External',
  cloud: 'Cloud',
  partner: 'Partner',
  vendor: 'Vendor',
  shadow: 'Shadow IT',
}

export const ASSET_SCOPE_DESCRIPTIONS: Record<AssetScope, string> = {
  internal: 'Company-owned internal infrastructure',
  external: 'Internet-facing company assets',
  cloud: 'Cloud-hosted resources (AWS, GCP, Azure)',
  partner: 'Partner or affiliate managed assets',
  vendor: 'Third-party vendor systems',
  shadow: 'Unknown or shadow IT assets',
}

/**
 * Exposure Level - Network accessibility perspective
 * Indicates how accessible the asset is from the internet
 */
export type ExposureLevel =
  | 'public' // Directly accessible from internet
  | 'restricted' // Behind authentication/VPN but externally accessible
  | 'private' // Only accessible from internal network
  | 'isolated' // Air-gapped or highly restricted
  | 'unknown' // Exposure not yet determined

export const EXPOSURE_LEVEL_LABELS: Record<ExposureLevel, string> = {
  public: 'Public',
  restricted: 'Restricted',
  private: 'Private',
  isolated: 'Isolated',
  unknown: 'Unknown',
}

export const EXPOSURE_LEVEL_DESCRIPTIONS: Record<ExposureLevel, string> = {
  public: 'Directly accessible from the internet',
  restricted: 'Behind authentication or VPN but externally accessible',
  private: 'Only accessible from internal network',
  isolated: 'Air-gapped or highly restricted environment',
  unknown: 'Exposure level not yet determined',
}

export const ASSET_TYPE_LABELS: Record<AssetType, string> = {
  // External Attack Surface
  domain: 'Domain',
  certificate: 'Certificate',
  ip_address: 'IP Address',
  // Applications
  website: 'Website',
  api: 'API',
  mobile_app: 'Mobile App',
  application: 'Application',
  endpoint: 'Endpoint',
  // Cloud
  cloud_account: 'Cloud Account',
  compute: 'Compute',
  storage: 'Storage',
  serverless: 'Serverless',
  // Infrastructure
  host: 'Host',
  container: 'Container',
  database: 'Database',
  network: 'Network',
  vpc: 'VPC',
  subnet: 'Subnet',
  load_balancer: 'Load Balancer',
  firewall: 'Firewall',
  kubernetes_cluster: 'Kubernetes Cluster',
  kubernetes_namespace: 'Kubernetes Namespace',
  container_registry: 'Container Registry',
  // Data
  data_store: 'Data Store',
  s3_bucket: 'S3 Bucket',
  // Identity
  iam_user: 'IAM User',
  iam_role: 'IAM Role',
  service_account: 'Service Account',
  // Code & CI/CD
  repository: 'Repository',
  // Recon-specific
  http_service: 'HTTP Service',
  open_port: 'Open Port',
  discovered_url: 'Discovered URL',
  // Discovery
  subdomain: 'Subdomain',
  web_application: 'Web Application',
  // Unclassified
  unclassified: 'Unclassified',
  kubernetes: 'Kubernetes',
  identity: 'Identity',
  // Legacy types (deprecated)
  service: 'Service',
  credential: 'Credential',
  mobile: 'Mobile App',
}

/**
 * An asset type is a neutral classification (research/247): its icon and word
 * identify it, never a hue. The icon tile of every asset picker uses this.
 */
export const ASSET_TYPE_TILE = { bg: 'bg-muted', text: 'text-muted-foreground' } as const

export const ASSET_TYPE_ICONS: Record<AssetType, string> = {
  domain: 'Globe',
  certificate: 'ShieldCheck',
  ip_address: 'Network',
  website: 'MonitorSmartphone',
  api: 'Zap',
  mobile_app: 'Smartphone',
  application: 'AppWindow',
  endpoint: 'Link',
  cloud_account: 'Cloud',
  compute: 'Server',
  storage: 'HardDrive',
  serverless: 'Cpu',
  host: 'Server',
  container: 'Boxes',
  database: 'Database',
  network: 'Network',
  vpc: 'Network',
  subnet: 'Network',
  load_balancer: 'Scale',
  firewall: 'Shield',
  kubernetes_cluster: 'Boxes',
  kubernetes_namespace: 'FolderOpen',
  container_registry: 'Package',
  data_store: 'Database',
  s3_bucket: 'HardDrive',
  iam_user: 'User',
  iam_role: 'Key',
  service_account: 'UserCheck',
  repository: 'GitBranch',
  http_service: 'Radio',
  open_port: 'LockOpen',
  discovered_url: 'Link2',
  subdomain: 'Globe',
  web_application: 'MonitorSmartphone',
  unclassified: 'HelpCircle',
  kubernetes: 'Cloud',
  identity: 'User',
  // Legacy types (deprecated)
  service: 'Zap',
  credential: 'KeyRound',
  mobile: 'Smartphone',
}

export const ASSET_TYPE_DESCRIPTIONS: Record<AssetType, string> = {
  domain: 'Root domains and subdomains',
  certificate: 'SSL/TLS certificates',
  ip_address: 'IPv4/IPv6 addresses and ASN information',
  website: 'Web applications and sites',
  api: 'REST, GraphQL, gRPC endpoints',
  mobile_app: 'iOS and Android applications',
  application: 'Software applications',
  endpoint: 'Service endpoints',
  cloud_account: 'AWS accounts, GCP projects, Azure subscriptions',
  compute: 'Virtual machines and instances',
  storage: 'S3 buckets, Azure Blobs, GCS buckets',
  serverless: 'Lambda functions, Cloud Functions, Cloud Run',
  host: 'Physical and virtual servers',
  container: 'Docker and Kubernetes workloads',
  database: 'Database instances and clusters',
  network: 'VPCs, firewalls, load balancers',
  vpc: 'Virtual Private Clouds',
  subnet: 'Network subnets',
  load_balancer: 'Load balancers and traffic managers',
  firewall: 'Firewalls and security groups',
  kubernetes_cluster: 'Kubernetes clusters (EKS, GKE, AKS)',
  kubernetes_namespace: 'Kubernetes namespaces',
  container_registry: 'Container image registries',
  data_store: 'Key-value stores, caches, queues',
  s3_bucket: 'Object storage buckets',
  iam_user: 'IAM user accounts',
  iam_role: 'IAM roles and policies',
  service_account: 'Service accounts and machine identities',
  repository: 'Source code repositories',
  http_service: 'HTTP/HTTPS services (discovered)',
  open_port: 'Open network ports (discovered)',
  discovered_url: 'URLs and endpoints (discovered)',
  subdomain: 'Subdomains',
  web_application: 'Web applications',
  unclassified: 'Assets not yet classified',
  kubernetes: 'Kubernetes clusters and namespaces',
  identity: 'IAM users, roles, and service accounts',
  // Legacy types (deprecated)
  service: 'Network services (SSH, HTTP, DB services)',
  credential: 'Credentials (deprecated - moved to Identities)',
  mobile: 'Mobile applications (deprecated - use mobile_app)',
}

/**
 * Asset type colors for UI badges and indicators
 */

/**
 * Asset Criticality Level: the business importance of the asset, with `none` =
 * Not rated. The scale (values, order, labels) is the shared @/lib/criticality.
 */
export type Criticality = CriticalityLevel
export { CRITICALITY_LABELS, CRITICALITY_DESCRIPTIONS } from '@/lib/criticality'

/**
 * CIA Impact Rating (CTEM Scoping critical-asset register)
 *
 * Per-dimension business-impact rating an operator assigns to an asset:
 * how severe the consequence would be if the asset's Confidentiality,
 * Integrity, or Availability were compromised. Distinct from `criticality`
 * (a single overall importance level) — CIA captures the three dimensions
 * separately, matching NIST FIPS-199 style impact assessment.
 *
 * Backed by api #467 (asset.impact_confidentiality / _integrity /
 * _availability). Each dimension is independently nullable: an unset
 * dimension means "not yet rated". The empty string clears a rating on
 * update.
 */
export type ImpactRating = 'low' | 'moderate' | 'high'

export const IMPACT_RATING_LABELS: Record<ImpactRating, string> = {
  low: 'Low',
  moderate: 'Moderate',
  high: 'High',
}

export const IMPACT_RATING_OPTIONS: { value: ImpactRating; label: string }[] = [
  { value: 'low', label: 'Low' },
  { value: 'moderate', label: 'Moderate' },
  { value: 'high', label: 'High' },
]

// CIA impact-rating levels live in src/lib/impact-colors.ts.

/**
 * Cloud Provider type
 */
export type CloudProvider = 'aws' | 'gcp' | 'azure' | 'oci' | 'alibaba' | 'digitalocean'

export const CLOUD_PROVIDER_LABELS: Record<CloudProvider, string> = {
  aws: 'Amazon Web Services',
  gcp: 'Google Cloud Platform',
  azure: 'Microsoft Azure',
  oci: 'Oracle Cloud',
  alibaba: 'Alibaba Cloud',
  digitalocean: 'DigitalOcean',
}

/**
 * Domain Discovery Source
 * How the domain was discovered
 */
export type DomainDiscoverySource =
  | 'dns' // DNS enumeration
  | 'cert_transparency' // Certificate Transparency logs
  | 'bruteforce' // Subdomain bruteforce
  | 'passive' // Passive recon (search engines, etc.)
  | 'manual' // Manually added
  | 'api_discovery' // Discovered via API endpoints
  | 'web_crawl' // Web crawler discovery

/**
 * An asset's properties (the API's `properties`, kept as `asset.metadata`).
 *
 * The keys are the registry's (server/configs/asset-types.yaml, generated into
 * `AssetPropertyKey`): web code reads and writes a property only by a schema
 * key, so a key outside the registry does not compile
 * (docs/architecture/asset-inventory-v2.md, "Property names"). Third-party
 * or custom keys (`x_` prefix) are kept and shown under "Other", and are
 * read only by listing the entries, never by name.
 */
export type AssetMetadata = Partial<Record<AssetPropertyKey, unknown>>

/**
 * Asset represents a single discoverable asset
 */
/**
 * Legacy derived category of an asset type (the `category` field of asset
 * responses), generated from server/configs/asset-types.yaml. New code uses the
 * RFC-042 class and lens (features/asset-types).
 */
export type AssetCategory = LegacyAssetCategory

export const ASSET_CATEGORY_LABELS: Readonly<Record<AssetCategory, string>> =
  LEGACY_ASSET_CATEGORY_LABELS

/**
 * A list row's triage (research/124, RFC-054 §15): the asset's attribution
 * and the active-scan gate's own answer, so the "not in scope: passive only"
 * badge never disagrees with a scan.
 */
export interface AssetTriage {
  /** confirmed (also without a record), discovered, needs_review, candidate, dependency, monitor_only, rejected */
  attributionState: string
  confidence: number
  humanDecided: boolean
  scanAllowed: boolean
  /** The gate's answer when a scan may not reach it (discovered, unattributed, rejected, ...). */
  scanBlockedBy?: string
  /** The refusal code (no_entry, excluded, rejected, ...). */
  scanRefusalCode?: string
  /**
   * Whether a scope entry covers it, from the scope engine (the list's
   * scope_status values): in_scope, not_covered, excluded or internal.
   * Independent of scanAllowed: scans may reach an asset no entry covers.
   */
  scopeStatus?: 'in_scope' | 'not_covered' | 'excluded' | 'internal'
}

/** The closed set of technology categories (RFC-112). */
export type TechnologyCategory =
  | 'web_server'
  | 'framework'
  | 'language'
  | 'js_library'
  | 'cdn'
  | 'hosting'
  | 'waf'
  | 'analytics'
  | 'security_header'
  | 'operating_system'
  | 'other'

/** One technology detected on an asset, as asset responses embed it. */
export interface AssetTechnologyBrief {
  name: string
  version?: string
  category: TechnologyCategory
}

/** What the IP addresses tab shows beside an address (names and ports are scan output: text only). */
export interface AssetIPContext {
  /** The /24 (IPv4) or /64 (IPv6) the address is in. */
  network?: string
  /** Up to three names resolving to the address. */
  names: string[]
  namesTotal: number
  /** Up to five open ports. */
  ports: { port: number; transport?: string; service?: string }[]
  portsTotal: number
}

export interface Asset {
  id: string
  type: AssetType
  subType?: string
  category?: AssetCategory
  name: string
  description?: string
  criticality: Criticality // Business importance level
  status: Status
  scope: AssetScope // Ownership/location classification
  /** Technologies detected on the asset (at most 20 on a list, all on one asset). */
  technologies?: AssetTechnologyBrief[]
  /** An address's network, names and open ports (IP addresses only). */
  ip?: AssetIPContext
  exposure: ExposureLevel // Network accessibility classification
  /**
   * Internet-facing: exposure is public or a source reported the asset
   * reachable from the internet. The one definition across the product
   * (API `internet_facing`, asset.InternetFacing).
   */
  isInternetFacing?: boolean
  /**
   * CTEM Scoping critical-asset register: per-dimension CIA business-impact
   * ratings (api #467). Each is independently optional — undefined means the
   * dimension has not been rated yet.
   */
  impactConfidentiality?: ImpactRating
  impactIntegrity?: ImpactRating
  impactAvailability?: ImpactRating
  /**
   * CTEM Scoping critical-asset register: whether this asset is part of the
   * control plane — infrastructure that governs other assets (identity,
   * orchestration, CI/CD, secret stores). Optional; undefined reads as
   * "unknown/not flagged" (api #467, backend `is_control_plane`).
   */
  isControlPlane?: boolean
  /**
   * Crown jewel (backend `is_crown_jewel`, the assets column). Set only
   * through PATCH /assets/{id}/crown-jewel, never through properties.
   */
  isCrownJewel?: boolean
  /** An edit that lowers risk inputs and waits for a second person's approval. */
  pendingRiskRequest?: RiskRequest
  /** Tags the platform derives from bug-bounty program links (read-only). */
  systemTags?: string[]
  /** Came with a bug-bounty program and no own scope covers it. */
  programOnly?: boolean
  /** Triage (list rows asked with_triage): attribution and what a scan would do now. */
  triage?: AssetTriage
  /** The derived monitoring state (list rows asked with_triage). */
  monitoringState?: string
  /**
   * The asset is a CDN, edge, hosting or cloud-shared address, or a name or
   * service served through one (API `edge`, research/259). A label only.
   */
  edge?: AssetEdge
  riskScore: number // 0-100: open findings x exposure x criticality (asset-risk-score.md)
  /** false = never scored (riskScore is not a real 0); undefined = not known by this payload. */
  riskScored?: boolean
  /** When a scan last reached the asset (`at` null: never); absent = not known. */
  lastScan?: { at?: string | null }
  /** When the stored score was last computed. */
  riskScoredAt?: string
  /** An input changed and the rescore is queued. */
  riskScorePending?: boolean
  findingCount: number
  /** Open findings per severity (assets.finding_severity_counts). */
  findingSeverityCounts?: Partial<Record<'critical' | 'high' | 'medium' | 'low' | 'info', number>>
  /** Parent asset, e.g. the domain of a subdomain. */
  parentId?: string
  /** ID in the source system (cloud provider, SCM, scanner). */
  externalId?: string
  /** How the asset entered the inventory: sensor, integration, manual, import... */
  discoverySource?: string
  /** Tool that discovered it, e.g. "betterleaks", "subfinder". */
  discoveryTool?: string
  discoveredAt?: string
  complianceScope?: string[]
  dataClassification?: string
  piiDataExposed?: boolean
  phiDataExposed?: boolean
  syncStatus?: string
  lastSyncedAt?: string
  groupId?: string // Optional - asset can be ungrouped
  groupName?: string
  provider?: string // SCM provider or asset source (github, gitlab, etc.)
  /**
   * Free-text owner reference. Distinct from `primaryOwner` (which links to a
   * known user/group entity) — `ownerRef` is a label that lets the org track
   * an asset's owning team / contact / cost center even when no user record
   * exists. Persisted to assets.owner_ref (max 500 chars).
   */
  ownerRef?: string
  metadata: AssetMetadata
  tags?: string[]
  primaryOwner?: OwnerBrief
  firstSeen: string
  lastSeen: string
  createdAt: string
  updatedAt: string

  /**
   * ISO timestamp the lifecycle worker is paused on this asset
   * until. Set by operator snooze. Null/undefined means no active
   * snooze. Drives the "snoozed" suffix on AssetStatusBadge.
   */
  lifecyclePausedUntil?: string | null
  /**
   * What the coverage checks observed about whether the asset is still
   * there (api docs/architecture/asset-liveness.md). Absent: not checked.
   */
  liveness?: AssetLiveness
  /** Why the asset is out of scope, on a list; do_not_scan hides nothing. */
  outOfScopeKind?: string
  /** That reason hides it from default lists and figures. */
  outOfScope?: boolean

  /**
   * When true, the background lifecycle worker will never change
   * this asset's status. Operator has taken explicit control.
   */
  manualStatusOverride?: boolean

  /** Repository extension (populated for type=repository) */
  repository?: RepositoryExtension
}

/**
 * Input for creating a new asset
 * Used when creating assets independently or within a group
 */
export interface CreateAssetInput {
  type: AssetType
  /**
   * The kind within the type, from the registry's closed list
   * (`ASSET_SUB_TYPES`). Typed pages send theirs (websites → `website`), so
   * the new asset shows on the page that created it.
   */
  subType?: string
  name: string
  description?: string
  criticality?: Criticality // Defaults to 'medium' if not provided
  scope?: AssetScope // Defaults to 'internal' if not provided
  exposure?: ExposureLevel // Defaults to 'unknown' if not provided
  /**
   * CIA impact ratings (api #467). Empty string / undefined leaves the
   * dimension unrated.
   */
  impactConfidentiality?: ImpactRating | ''
  impactIntegrity?: ImpactRating | ''
  impactAvailability?: ImpactRating | ''
  groupId?: string // Optional - can create ungrouped assets
  /** Free-text owner reference (team / contact / cost center). Max 500 chars. */
  ownerRef?: string
  metadata?: AssetMetadata
  tags?: string[]
  /**
   * Why exposure or criticality is lowered. Required by the API when the change
   * would drop an open P0/P1 finding on the asset.
   */
  riskChangeReason?: string
}

/**
 * Input for updating an asset
 */
export interface UpdateAssetInput {
  name?: string
  description?: string
  criticality?: Criticality
  scope?: AssetScope
  exposure?: ExposureLevel
  /**
   * CIA impact ratings (api #467). Empty string clears a previously-set
   * rating; undefined leaves it unchanged.
   */
  impactConfidentiality?: ImpactRating | ''
  impactIntegrity?: ImpactRating | ''
  impactAvailability?: ImpactRating | ''
  groupId?: string | null // null to remove from group
  /** Free-text owner reference (team / contact / cost center). Max 500 chars. */
  ownerRef?: string
  metadata?: AssetMetadata
  /**
   * Tags to add and to remove. An edit never sends the whole list: every
   * stored tag it does not name stays (`features/assets/lib/tag-change.ts`).
   */
  tagsAdd?: string[]
  tagsRemove?: string[]
  /**
   * Why exposure or criticality is lowered. Required by the API when the change
   * would drop an open P0/P1 finding on the asset.
   */
  riskChangeReason?: string
  /** The value each edited field had when it was read (`lib/asset-conflict.ts`). */
  expected?: AssetValues
}

/**
 * Bulk operation to assign assets to a group
 */
export interface AssignAssetsToGroupInput {
  assetIds: string[]
  groupId: string
}

/**
 * Bulk operation to remove assets from their groups
 */
export interface UnassignAssetsInput {
  assetIds: string[]
}

/**
 * Asset statistics summary
 */
export interface AssetStats {
  totalAssets: number
  byType: Record<AssetType, number>
  byStatus: Record<Status, number>
  byCriticality: Record<Criticality, number>
  byScope: Record<AssetScope, number>
  byExposure: Record<ExposureLevel, number>
  averageRiskScore: number
  highRiskCount: number // Assets with risk_score >= 70
  totalFindings: number
}

// ============================================
// Repository Extension Types (for repository assets)
// ============================================

/**
 * Repository visibility
 */
export type RepoVisibility = 'public' | 'private' | 'internal'

export const REPO_VISIBILITY_LABELS: Record<RepoVisibility, string> = {
  public: 'Public',
  private: 'Private',
  internal: 'Internal',
}

/**
 * SCM Provider type
 */
export type SCMProvider =
  'github' | 'gitlab' | 'bitbucket' | 'azure_devops' | 'codecommit' | 'local'

export const SCM_PROVIDER_LABELS = SCM_LABELS as Record<SCMProvider, string>

/**
 * RepositoryExtension represents extended data for repository assets.
 * This is returned alongside the Asset when fetching repository-type assets.
 */
export interface RepositoryExtension {
  assetId: string // Link to parent Asset
  repoId?: string // External repo ID from provider
  fullName: string // owner/repo format
  scmOrganization?: string // GitHub org, GitLab group, etc.
  cloneUrl?: string
  webUrl?: string
  sshUrl?: string
  defaultBranch?: string
  visibility?: RepoVisibility
  language?: string // Primary language
  languages?: Record<string, number> // {"Go": 45000, "TypeScript": 30000}
  topics?: string[]
  // Repository stats
  stars: number
  forks: number
  watchers: number
  openIssues: number
  contributorsCount: number
  sizeKb: number
  // Branch stats
  branchCount: number
  protectedBranchCount: number
  // Component/dependency stats
  componentCount: number
  vulnerableComponentCount: number
  // Finding stats
  findingCount: number
  // Scan configuration
  scanEnabled: boolean
  scanSchedule?: string // Cron expression
  lastScannedAt?: string
  // External repository timestamps
  repoCreatedAt?: string
  repoUpdatedAt?: string
  repoPushedAt?: string
}

/**
 * Asset with repository extension (combined response)
 */
export interface AssetWithRepository extends Asset {
  repository?: RepositoryExtension
}

/**
 * Input for creating a repository asset
 */
export interface CreateRepositoryAssetInput {
  name: string
  criticality?: Criticality
  scope?: AssetScope
  exposure?: ExposureLevel
  description?: string
  tags?: string[]
  // Repository-specific fields
  provider?: SCMProvider
  externalId?: string
  repoId?: string
  fullName: string
  scmOrganization?: string
  cloneUrl?: string
  webUrl?: string
  sshUrl?: string
  defaultBranch?: string
  /** Set when the code host named defaultBranch; left out, it is a person's choice */
  defaultBranchSource?: 'code_host'
  visibility?: RepoVisibility
  language?: string
  languages?: Record<string, number>
  topics?: string[]
  stars?: number
  forks?: number
  watchers?: number
  openIssues?: number
  sizeKb?: number
  // Scan settings
  scanEnabled?: boolean
  scanSchedule?: string
  // Timestamps
  repoCreatedAt?: string
  repoUpdatedAt?: string
  repoPushedAt?: string
}

/**
 * Input for updating a repository extension
 */
export interface UpdateRepositoryExtensionInput {
  repoId?: string
  fullName?: string
  scmOrganization?: string
  cloneUrl?: string
  webUrl?: string
  sshUrl?: string
  defaultBranch?: string
  visibility?: RepoVisibility
  language?: string
  languages?: Record<string, number>
  topics?: string[]
  stars?: number
  forks?: number
  watchers?: number
  openIssues?: number
  contributorsCount?: number
  sizeKb?: number
  branchCount?: number
  protectedBranchCount?: number
  componentCount?: number
  // Scan settings
  scanEnabled?: boolean
  scanSchedule?: string
  // Timestamps
  repoCreatedAt?: string
  repoUpdatedAt?: string
  repoPushedAt?: string
}

// ============================================
// Kubernetes Types
// ============================================

export type K8sClusterStatus = 'healthy' | 'warning' | 'critical' | 'unknown'

/**
 * Kubernetes Cluster
 */
export interface K8sCluster {
  id: string
  name: string
  provider: 'eks' | 'gke' | 'aks' | 'self-managed' | 'k3s' | 'openshift'
  version: string
  region?: string
  nodeCount: number
  namespaceCount: number
  workloadCount: number
  podCount: number
  status: K8sClusterStatus
  riskScore: number
  findingCount: number
  apiServerUrl?: string
  createdAt: string
  lastSeen: string
  /** Asset metadata tags inherited from the base assets table. */
  tags?: string[]
}

export type WorkloadType =
  'deployment' | 'statefulset' | 'daemonset' | 'job' | 'cronjob' | 'replicaset'

/**
 * Kubernetes Workload (Deployment, StatefulSet, DaemonSet, etc.)
 */
export interface K8sWorkload {
  id: string
  name: string
  type: WorkloadType
  clusterId: string
  clusterName: string
  namespace: string
  replicas: number
  readyReplicas: number
  images: string[]
  labels?: Record<string, string>
  status: 'running' | 'pending' | 'failed' | 'unknown'
  riskScore: number
  findingCount: number
  cpuRequest?: string
  cpuLimit?: string
  memoryRequest?: string
  memoryLimit?: string
  createdAt: string
  lastSeen: string
  /** Asset metadata tags inherited from the base assets table. */
  tags?: string[]
}

/**
 * Container Image
 */
export interface ContainerImage {
  id: string
  name: string
  tag: string
  fullName: string // name:tag
  registry: string
  digest?: string
  size?: number // in MB
  os?: string
  architecture?: string
  workloadCount: number // Number of workloads using this image
  vulnerabilities: {
    critical: number
    high: number
    medium: number
    low: number
  }
  riskScore: number
  lastScanned?: string
  pushedAt?: string
  createdAt: string
  /** Asset metadata tags (the JSONB asset.tags column).
   *  Note: distinct from `tag` above which is the docker image tag. */
  tags?: string[]
}

// ============================================
// API Types
// ============================================

export type ApiType = 'rest' | 'graphql' | 'grpc' | 'websocket' | 'soap'
export type ApiAuthType = 'none' | 'api_key' | 'oauth2' | 'jwt' | 'basic' | 'mtls'
export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'HEAD' | 'OPTIONS'

/**
 * API Endpoint represents a single API endpoint
 */
export interface ApiEndpoint {
  id: string
  apiId: string
  apiName: string
  path: string
  method: HttpMethod
  description?: string
  parameters?: {
    name: string
    in: 'query' | 'path' | 'header' | 'body'
    required: boolean
    type: string
  }[]
  responseType?: string
  authenticated: boolean
  deprecated: boolean
  riskScore: number
  findingCount: number
  lastCalled?: string
  avgResponseTime?: number // in ms
  errorRate?: number // percentage
  createdAt: string
  lastSeen: string
}

/**
 * API represents a collection of endpoints
 */
export interface Api {
  id: string
  name: string
  description?: string
  type: ApiType
  baseUrl: string
  version?: string
  authType: ApiAuthType
  status: 'active' | 'inactive' | 'deprecated' | 'development'
  endpointCount: number
  documentationUrl?: string
  openApiSpec: boolean
  owner?: string
  team?: string
  riskScore: number
  findingCount: number
  // Traffic stats
  requestsPerDay?: number
  avgResponseTime?: number
  errorRate?: number
  // Security
  tlsVersion?: string
  corsEnabled?: boolean
  rateLimitEnabled?: boolean
  rateLimit?: number
  // Timestamps
  createdAt: string
  lastSeen: string
  lastActivity?: string
  // Tags — same field as on the base asset entity. The Api type is a
  // frontend projection of an asset row, so it inherits tags from the
  // backend `assets.tags` JSONB column.
  tags?: string[]
}

// ============================================
// Finding Types (for asset drill-down)
// ============================================

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type FindingType =
  'vulnerability' | 'misconfiguration' | 'exposure' | 'secret' | 'compliance'
export type FindingStatus = 'open' | 'in_progress' | 'resolved' | 'accepted' | 'false_positive'

/**
 * Finding associated with an asset
 */
export interface AssetFinding {
  /** The place on the asset (port, path or URL path); empty when the asset is the whole location. */
  place?: string
  id: string
  type: FindingType
  severity: FindingSeverity
  status: FindingStatus
  title: string
  description: string
  assetId: string
  assetName: string
  assetType: AssetType
  // Vulnerability specific
  cveId?: string
  cvssScore?: number
  cweId?: string
  // Misconfiguration specific
  rule?: string
  benchmark?: string // CIS, etc.
  // Remediation
  remediation?: string
  references?: string[]
  // Timestamps
  firstSeen: string
  lastSeen: string
  resolvedAt?: string
}

// ============================================
// Asset Ownership Types
// ============================================

/**
 * Ownership type for asset owners
 */
export type OwnershipType = 'primary' | 'secondary' | 'stakeholder' | 'informed' | 'regulatory'

export const OWNERSHIP_TYPE_LABELS: Record<OwnershipType, string> = {
  primary: 'Primary',
  secondary: 'Secondary',
  stakeholder: 'Stakeholder',
  informed: 'Informed',
  regulatory: 'Regulatory',
}

/**
 * Plain-language explanation of each ownership type, surfaced in the
 * Add/Edit Owner picker so users don't have to guess what each role
 * means. Loosely based on the RACI model.
 */
export const OWNERSHIP_TYPE_DESCRIPTIONS: Record<OwnershipType, string> = {
  primary: 'Accountable owner — main point of contact for this asset.',
  secondary: 'Backup owner — covers when the primary is unavailable.',
  stakeholder: 'Has interest in the asset but does not operate it day-to-day.',
  informed: 'Notified about changes and incidents but takes no action.',
  regulatory: 'Compliance / audit owner — responsible for regulatory obligations.',
}

/**
 * Who created an owner row: a person (`manual`), a group scope rule
 * (`scope_rule`), or the match of the asset's owner reference to a member's
 * email (`owner_ref`; removing it clears the owner reference).
 */
export type OwnerAssignmentSource = 'manual' | 'scope_rule' | 'owner_ref'

/**
 * Asset owner returned from the API. asset_owners is the only owner model.
 */
export interface AssetOwner {
  id: string
  userId?: string
  userName?: string
  userEmail?: string
  groupId?: string
  groupName?: string
  ownershipType: OwnershipType
  assignedAt: string
  assignedByName?: string
  assignmentSource: OwnerAssignmentSource
}

/**
 * Primary owner brief (lightweight, included in asset list response)
 */
export interface OwnerBrief {
  id: string
  type: 'user' | 'group'
  name: string
  email?: string
}

/**
 * Input for adding an owner to an asset
 */
export interface AddAssetOwnerInput {
  userId?: string
  groupId?: string
  ownershipType: OwnershipType
}

/**
 * Input for updating an owner's type
 */
export interface UpdateAssetOwnerInput {
  ownershipType: OwnershipType
}

/**
 * A provider's shared address (API `edge`): `address` is set when the asset
 * or scope entry IS the provider's address (the pattern an exclusion takes),
 * absent for a name or service served through the provider.
 */
export interface AssetEdge {
  class: 'edge' | 'saas_hosting' | 'cloud_shared'
  provider: string
  address?: string
}

/** An asset's liveness state. */
export type AssetLivenessState = 'unknown' | 'alive' | 'unreachable' | 'unresolvable' | 'gone'

/** An asset's liveness as the API returns it (camelCased). */
export interface AssetLiveness {
  state: AssetLivenessState
  /** no_answer, nxdomain, resolver_failed, dangling, nxdomain_confirmed, host_gone */
  reason?: string
  since?: string
  lastCheckedAt?: string
  /** Name of the scan zone or sensor of the last check. */
  lastCheckedBy?: string
  lastCapability?: string
  lastOutcome?: string
  lastAliveAt?: string
}
