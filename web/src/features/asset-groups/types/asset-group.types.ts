/**
 * Asset Group Types
 *
 * Type definitions for asset groups
 */

import type { Environment, Criticality } from '@/features/shared/types'
import type { AssetType, AssetMetadata } from '@/features/assets/types'

/**
 * Asset Group for organizing assets
 */
export interface AssetGroup {
  id: string
  name: string
  description?: string
  environment: Environment
  criticality: Criticality

  // Business Context (CTEM Scoping)
  businessUnit?: string
  owner?: string
  ownerEmail?: string
  tags?: string[]

  // Asset counts
  assetCount: number
  domainCount: number
  websiteCount: number
  serviceCount: number
  repositoryCount: number
  /** @deprecated Use repositoryCount instead */
  projectCount: number
  cloudCount: number
  credentialCount: number

  // Risk metrics
  riskScore: number
  /** Assets no scan reached yet (useNeverScanned); absent = not known. */
  neverScanned?: number
  neverScannedPending?: boolean
  findingCount: number

  // Timestamps
  createdAt: string
  updatedAt: string

  /** Set when the group fills itself by a rule. */
  rule?: import('./group-rule.types').GroupRule
}

// ============================================
// Input Types for Group Operations
// ============================================

/**
 * Input for creating a new asset within group creation flow
 */
export interface CreateAssetInGroupInput {
  type: AssetType
  name: string
  description?: string
  metadata?: Partial<AssetMetadata>
  tags?: string[]
}

/**
 * Input for creating a new asset group
 * Supports adding assets directly during group creation
 */
export interface CreateAssetGroupInput {
  name: string
  description?: string
  environment: Environment
  criticality: Criticality

  // Business Context (CTEM Scoping)
  businessUnit?: string
  owner?: string
  ownerEmail?: string
  tags?: string[]

  /**
   * New assets to create and add to this group
   * These assets will be created along with the group
   */
  newAssets?: CreateAssetInGroupInput[]

  /**
   * IDs of existing ungrouped assets to add to this group
   */
  existingAssetIds?: string[]

  /** A rule that fills the group (evaluated as the caller, inside their data scope). */
  rule?: import('./group-rule.types').GroupRuleDocument

  /** A pasted list added once the group exists. */
  paste?: { text: string; createMissing: boolean }
}

/**
 * Input for updating an asset group
 */
export interface UpdateAssetGroupInput {
  name?: string
  description?: string
  environment?: Environment
  criticality?: Criticality

  // Business Context (CTEM Scoping)
  businessUnit?: string
  owner?: string
  ownerEmail?: string
  tags?: string[]
}

/**
 * Input for adding assets to an existing group
 */
export interface AddAssetsToGroupInput {
  groupId: string
  /**
   * New assets to create and add
   */
  newAssets?: CreateAssetInGroupInput[]
  /**
   * Existing asset IDs to move to this group
   */
  existingAssetIds?: string[]
}

/**
 * Input for removing assets from a group (makes them ungrouped)
 */
export interface RemoveAssetsFromGroupInput {
  groupId: string
  assetIds: string[]
}

/**
 * Input for moving assets between groups
 */
export interface MoveAssetsBetweenGroupsInput {
  assetIds: string[]
  fromGroupId: string
  toGroupId: string
}

// ============================================
// Group Statistics
// ============================================

/**
 * Statistics for asset groups
 */
export interface AssetGroupStats {
  totalGroups: number
  byEnvironment: Record<Environment, number>
  byCriticality: Record<Criticality, number>
  totalAssetsInGroups: number
  ungroupedAssetsCount: number
  averageAssetsPerGroup: number
}

/**
 * A member asset of a group as the group pages show it. `type` is the stored
 * asset type (domain, subdomain, application, ip_address, ...): label it
 * with the asset type registry, never fold it into a fixed list.
 */
export interface GroupAsset {
  id: string
  type: string
  name: string
  status: string
  riskScore: number
  /** When a scan last reached the asset (`at` null: never). */
  lastScan?: { at?: string | null }
  findingCount: number
  lastSeen: string
  /** How the asset joined the group. Empty for a response without it. */
  source?: 'rule' | 'manual' | 'paste'
  addedAt?: string
}

/** A finding on a group member. `open` follows the findings' open statuses. */
export interface GroupFinding {
  id: string
  title: string
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
  /** The stored finding status (new, confirmed, in_progress, resolved, ...). */
  status: string
  /** Open (new, confirmed, in progress, fix applied): what the group's finding count counts. */
  open: boolean
  assetName: string
  discoveredAt: string
}
