import { adminFetcher, AdminApiError } from '@console/lib/admin-api/client'
import type { AdminIdentity } from '../types'

export const SESSION_KEY = '/auth/validate'

/** The console session, or null when there is none (401). */
export async function fetchAdminSession(path: string): Promise<AdminIdentity | null> {
  try {
    return await adminFetcher<AdminIdentity>(path)
  } catch (e) {
    if (e instanceof AdminApiError && e.status === 401) return null
    throw e
  }
}
