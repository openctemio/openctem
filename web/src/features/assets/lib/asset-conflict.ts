/**
 * Two people editing one asset (server/docs/specs/asset-two-editors.md).
 *
 * An edit sends only the fields the person changed, each with the value it was
 * made on. When someone else changed one of them meanwhile the API refuses the
 * edit with 409 ASSET_CHANGED and the current values, and nothing is overwritten.
 * What a scan writes, and an edit of another field, never get in the way.
 */
import { ApiClientError } from '@/lib/api/error-handler'
import type { Asset, UpdateAssetInput } from '../types'

export const ASSET_CHANGED_CODE = 'ASSET_CHANGED'

/** Field of an edit, and its name in the API. */
const COMPARED = {
  name: 'name',
  description: 'description',
  criticality: 'criticality',
  scope: 'scope',
  exposure: 'exposure',
  ownerRef: 'owner_ref',
  impactConfidentiality: 'impact_confidentiality',
  impactIntegrity: 'impact_integrity',
  impactAvailability: 'impact_availability',
} as const

export type ComparedField = keyof typeof COMPARED
export type AssetValues = Partial<Record<ComparedField, string>>

const FIELDS = Object.keys(COMPARED) as ComparedField[]

/**
 * The edit without the fields that hold what was shown, and with the values the
 * others were made on. `seen` replaces a shown value by one the person was told
 * about since (a refused save).
 */
export function editOf(
  shown: Asset,
  input: UpdateAssetInput,
  seen: AssetValues = {}
): UpdateAssetInput {
  const edit: UpdateAssetInput = { ...input }
  const expected: AssetValues = {}
  for (const field of FIELDS) {
    if (input[field] === undefined) continue
    if (input[field] === (shown[field] ?? '')) delete edit[field]
    else expected[field] = seen[field] ?? shown[field] ?? ''
  }
  return Object.keys(expected).length > 0 ? { ...edit, expected } : edit
}

/** The expected values as the API names them. */
export function expectedBody(expected?: AssetValues): Record<string, string> | undefined {
  if (!expected) return undefined
  return Object.fromEntries(
    Object.entries(expected).map(([field, value]) => [COMPARED[field as ComparedField], value])
  )
}

/** The current values of the fields someone else changed, or null for another error. */
export function assetConflict(error: unknown): AssetValues | null {
  if (!(error instanceof ApiClientError) || error.code !== ASSET_CHANGED_CODE) return null
  const current = (error.details as { current?: Record<string, unknown> } | undefined)?.current
  const values: AssetValues = {}
  for (const field of FIELDS) {
    const value = current?.[COMPARED[field]]
    if (typeof value === 'string') values[field] = value
  }
  return values
}
