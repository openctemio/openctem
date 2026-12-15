/**
 * Controls that are not met: every control that is neither implemented,
 * partial nor not applicable, assessed as missing or not assessed at all.
 */
export function frameworkMissing(c: {
  total: number
  implemented: number
  partial: number
  notApplicable: number
}): number {
  return Math.max(c.total - c.implemented - c.partial - c.notApplicable, 0)
}
