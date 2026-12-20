/**
 * Archived assets leave the default inventory list. Archive is what the
 * inventory offers for an asset that cannot be deleted because it has
 * findings; the list must then stop showing it, or the person sees the same
 * rows after "Archived 2 assets" and cannot tell anything happened.
 */
import { describe, expect, it } from 'vitest'
import { DEFAULT_STATUSES, statusQuery } from '../inventory-url'
import { toSearchFilters } from '../../components/inventory/all-assets-inventory'

describe('inventory default status', () => {
  it('lists active and inactive assets, not archived ones, when no status is chosen', () => {
    expect(DEFAULT_STATUSES).toEqual(['active', 'inactive'])
    expect(statusQuery({})).toEqual(['active', 'inactive'])
    expect(statusQuery({ statuses: [] })).toEqual(['active', 'inactive'])
  })

  it('lists archived assets when the Archived status is chosen', () => {
    expect(statusQuery({ statuses: ['archived'] })).toEqual(['archived'])
    expect(statusQuery({ statuses: ['active', 'archived'] })).toEqual(['active', 'archived'])
  })

  it('sends the default status to the list request', () => {
    expect(toSearchFilters({}).statuses).toEqual(['active', 'inactive'])
    expect(toSearchFilters({ search: 'web' }).statuses).toEqual(['active', 'inactive'])
    expect(toSearchFilters({ statuses: ['archived'] }).statuses).toEqual(['archived'])
  })
})
