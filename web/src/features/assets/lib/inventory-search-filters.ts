/**
 * The asset list's read, from the inventory filter model. One function, so
 * a page that counts a view of the list (My Work's "Assets I own") makes the
 * very read the list makes and the two numbers cannot differ.
 */
import type { AssetSearchFilters } from '../hooks/use-assets'
import {
  attributionQuery,
  DEFAULT_PAGE_SIZE,
  statusQuery,
  type InventoryFilters,
} from './inventory-url'

/** Translate the inventory filter model into the useAssets query shape. */
export function toSearchFilters(f: InventoryFilters): AssetSearchFilters {
  return {
    search: f.search,
    types: f.types,
    lenses: f.lens ? [f.lens] : undefined,
    subType: f.subType,
    minRiskScore: f.minRiskScore,
    propertiesFilter: f.propertiesFilter,
    criticalities: f.criticalities,
    statuses: statusQuery(f),
    scopes: f.scopes,
    exposures: f.exposures,
    tags: f.tags,
    tagsMode: f.tagsMode,
    excludeTags: f.excludeTags,
    dataClassifications: f.dataClassifications,
    environments: f.environments,
    providers: f.providers,
    businessUnitIds: f.businessUnitIds,
    hasOwner: f.hasOwner,
    ownedBy: f.ownedBy,
    isControlPlane: f.isControlPlane,
    isInternetFacing: f.isInternetFacing,
    isCrownJewel: f.isCrownJewel,
    isPrimary: f.isPrimary,
    programAssets: f.programAssets,
    freshness: f.freshness,
    resolution: f.resolution,
    coverage: f.coverage,
    coverageCause: f.coverageCause,
    health: f.health,
    ownerConfirmation: f.ownerConfirmation,
    technologies: f.technologies,
    technologyCategories: f.technologyCategories,
    technologyVersion: f.technologyVersion,
    hasFindings: f.hasFindings,
    lastSeenBefore: f.lastSeenBefore,
    lastSeenAfter: f.lastSeenAfter,
    expiresAfter: f.expiresAfter,
    expiresBefore: f.expiresBefore,
    extra: f.extra,
    advanced: f.advanced,
    attribution: attributionQuery(f),
    outOfScope: f.outOfScope,
    scopeStatus: f.scopeStatus,
    monitoringState: f.monitoringState,
    liveness: f.liveness,
    discoveredBy: f.discoveredBy,
    firstSeenAfter: f.firstSeenAfter,
    firstSeenBefore: f.firstSeenBefore,
    // Each row's attribution and the scan gate's answer (the scope badge).
    // The browser tests know the list by it (e2e/helpers/assets-list.ts).
    withTriage: true,
    sort: f.sort,
    page: f.page ?? 1,
    pageSize: f.pageSize ?? DEFAULT_PAGE_SIZE,
  }
}
