/**
 * Inventory health gaps (server/docs/architecture/inventory-health.md): the
 * values of GET /assets?health=. missing_details: a field the asset's type
 * recommends is empty; missing_link: a link its type expects is absent.
 */
export const INVENTORY_HEALTH_GAPS = ['missing_details', 'missing_link'] as const

export type InventoryHealthGap = (typeof INVENTORY_HEALTH_GAPS)[number]

export function isInventoryHealthGap(v: unknown): v is InventoryHealthGap {
  return typeof v === 'string' && (INVENTORY_HEALTH_GAPS as readonly string[]).includes(v)
}
