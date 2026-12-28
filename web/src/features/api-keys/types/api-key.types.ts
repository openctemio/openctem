/**
 * API Key types — mirror the backend /api/v1/api-keys contract.
 */

export interface APIKey {
  id: string
  name: string
  description?: string
  key_prefix: string
  scopes: string[]
  rate_limit: number
  status: string // active | revoked | expired
  expires_at?: string
  last_used_at?: string
  last_used_ip?: string
  use_count: number
  created_at: string
  updated_at: string
  revoked_at?: string
  /** An active key minted for longer than the organization's current maximum. */
  exceeds_org_max?: boolean
  /** How many assets an active reading key sees: its owner's teams' only. */
  visible_assets?: number
  /** read: read-only key; import: may only send scan reports (service accounts). */
  access?: 'read' | 'import'
  import_asset_group_id?: string
  import_format?: string
}

export interface CreateAPIKeyRequest {
  name: string
  description?: string
  scopes: string[]
  rate_limit?: number
  /** Required by the API: 1 day to the organization's maximum (see lib/expiry). */
  expires_in_days: number
  /** "import": a service account's key that may only send scan reports. */
  access?: 'read' | 'import'
  /** Import keys: findings land only on this asset group's assets. */
  import_asset_group_id?: string
  /** Import keys: the only accepted format (for example ctis, or mapping:<name>). */
  import_format?: string
}

/** Create returns the plaintext key exactly once. */
export interface CreateAPIKeyResponse extends APIKey {
  key: string
}
