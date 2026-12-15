import type { APIKey } from '../types/api-key.types'

/**
 * Read an API key off the wire. The scopes column allows null, so a key can
 * arrive with `scopes: null`: it means no scopes, and every reader gets a list.
 */
export function normalizeApiKey<T extends Omit<APIKey, 'scopes'> & { scopes?: string[] | null }>(
  key: T
): Omit<T, 'scopes'> & { scopes: string[] } {
  return { ...key, scopes: Array.isArray(key.scopes) ? key.scopes : [] }
}

export function normalizeApiKeyList<R extends { data?: APIKey[] }>(res: R): R {
  return { ...res, data: (res.data ?? []).map(normalizeApiKey) }
}
