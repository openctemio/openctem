/**
 * Scan zone API types (RFC-023): /api/v1/scan-zones.
 * Contract: server/docs/architecture/scan-zones.md ("UI contract").
 */
import type { components } from '@/lib/api/generated/api.types'
import type { ScanTargetOptions, SkipGroup } from '@/lib/api/scan-types'

/** A tenant-owned set of address ranges and the sensors that may scan them. */
export interface ScanZone {
  id: string
  tenant_id: string
  name: string
  description: string
  is_default: boolean
  /** Normalised CIDRs, e.g. "10.20.0.0/16", "fd00:20::/48". */
  ranges: string[]
  sensor_ids: string[]
  created_by?: string
  created_at: string
  updated_at: string
}

export interface ScanZoneListResponse {
  data: ScanZone[]
  total: number
}

export interface CreateScanZoneRequest {
  name: string
  description?: string
  is_default?: boolean
  ranges: string[]
}

export interface UpdateScanZoneRequest {
  name?: string
  description?: string
  is_default?: boolean
  ranges?: string[]
}

export interface ScanZoneCoverageZone {
  zone_id: string
  name: string
  is_default: boolean
  has_private_range: boolean
  assigned_sensors: number
  healthy_sensors: number
  /** Assigned sensors somebody paused. Absent from an older API. */
  paused_sensors?: number
  /** Inventory addresses inside the zone's ranges. */
  addresses: number
}

export type ScanZoneCoverageWarningCode =
  | 'no_sensors_assigned'
  | 'private_ranges_without_healthy_sensor'
  | 'default_zone_without_healthy_sensor'
  | 'private_addresses_outside_zones'
  | 'public_addresses_without_default_zone'

export interface ScanZoneCoverageWarning {
  code: ScanZoneCoverageWarningCode | string
  zone_id?: string
  message: string
}

/** GET /api/v1/scan-zones/coverage */
export interface ScanZoneCoverage {
  inventory_addresses: number
  in_zones: number
  outside_public: number
  /** Private inventory addresses no zone holds: scans skip these. */
  outside_private: number
  has_default_zone: boolean
  zones: ScanZoneCoverageZone[]
  warnings: ScanZoneCoverageWarning[]
}

/** POST /api/v1/scan-zones/preview */
export interface ScanZonePreviewRequest {
  targets: string[]
  asset_group_ids: string[]
  scan_type: 'single' | 'workflow'
  scanner_name?: string
  /** Workflow scans. */
  scan_workflow_id?: string
  targets_per_job?: number
  /** null = Automatic (narrowest zone). */
  scan_zone_id?: string | null
  /** How the scan's runs resolve its selectors. */
  target_options?: ScanTargetOptions
}

export type ScanZonePreviewTargetStatus = 'zone' | 'unzoned' | 'uncovered'

export interface ScanZonePreviewTarget {
  target: string
  status: ScanZonePreviewTargetStatus
  zone_id?: string
  zone_name?: string
  /** The sensor the target's job would be pinned to (absent: waits in the zone, or unzoned). */
  sensor_id?: string
  reason?: string
  /** Skip reason of an uncovered target (SkipGroup.reason). */
  kind?: string
  /** What a hostname resolved to from the platform. */
  addresses?: string[]
}

export interface ScanZonePreviewZone {
  zone_id: string
  zone_name: string
  targets: number
  jobs: number
  queued_jobs: number
  sensor_ids: string[]
}

export interface ScanZonePreview {
  zones_enabled: boolean
  /** false: the tenant has no zones, or the scanner is not a network tool. */
  routed: boolean
  not_routed_reason?: string
  resolved_targets: number
  excluded_targets: number
  /** Scope-excluded targets, first 100. */
  excluded: string[]
  /** First 500, in input order. */
  targets: ScanZonePreviewTarget[]
  zones: ScanZonePreviewZone[]
  unzoned_targets: number
  uncovered_targets: number
  jobs: number
  targets_per_job: number
  selected_zone_id?: string
  warnings: string[]
  /** What the trigger would refuse with, when it would. */
  error?: { code: string; message: string }
  /** What the scan windows mean for the targets now (absent: none applies). RFC-067. */
  windows?: components['schemas']['github_com_openctemio_openctem_api_internal_app_scan.WindowPreview']
  /** Targets a run would dispatch, and every other one grouped by reason. */
  will_scan?: number
  skipped?: SkipGroup[]
  skipped_total?: number
  /** Names left out because they are outside the reader's access. */
  names_hidden?: number
  /** Warnings are left out and the error is shown by its code. */
  text_hidden?: boolean
}
