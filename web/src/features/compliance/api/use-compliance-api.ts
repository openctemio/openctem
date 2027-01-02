/**
 * Compliance Framework API Hooks
 *
 * SWR hooks for compliance frameworks, controls, assessments, and mappings.
 */

'use client'

import useSWR, { type SWRConfiguration } from 'swr'
import useSWRMutation from 'swr/mutation'
import { get, post, del } from '@/lib/api/client'
import { fetchRegisterPages, type AllPages } from '@/lib/api/fetch-all-pages'
import { handleApiError } from '@/lib/api/error-handler'
import type { ControlStatus, Priority } from '../types/compliance.types'

const defaultConfig: SWRConfiguration = {
  revalidateOnFocus: false,
  revalidateOnReconnect: true,
  shouldRetryOnError: (error) => {
    if (error?.statusCode >= 400 && error?.statusCode < 500) return false
    return true
  },
  errorRetryCount: 3,
  dedupingInterval: 2000,
  onError: (error) => {
    // A background read that 403s means the compliance module is off for this
    // tenant, or the role lacks the compliance permission. That is a "feature
    // unavailable" state the UI degrades by hiding the section — not a user
    // error worth a toast on an unrelated page. Log it, but stay silent.
    const isForbidden = error?.statusCode === 403
    handleApiError(error, { showToast: !isForbidden, logError: true })
  },
}

// ============================================
// TYPES
// ============================================

interface PaginatedResponse<T> {
  data: T[]
  total: number
  page: number
  per_page: number
  total_pages: number
}

export interface ComplianceFrameworkApi {
  id: string
  name: string
  slug: string
  version: string
  description: string
  category: string
  total_controls: number
  is_system: boolean
  is_active: boolean
  created_at: string
  updated_at: string
  /** The framework's stats, with include=stats (the frameworks list). */
  stats?: FrameworkStatsApi
}

export interface ComplianceControlApi {
  id: string
  framework_id: string
  control_id: string
  title: string
  description: string
  category: string
  parent_control_id?: string
  sort_order: number
  created_at: string
  /** Open mapped findings; absent without the permission to see them. */
  finding_count?: number
}

export interface ComplianceAssessmentApi {
  id: string
  framework_id: string
  control_id: string
  status: string
  priority?: string
  owner?: string
  notes?: string
  evidence_count: number
  finding_count?: number
  assessed_by?: string
  assessed_at?: string
  due_date?: string
  created_at: string
  updated_at: string
}

export interface ComplianceMappingApi {
  id: string
  finding_id: string
  control_id: string
  impact: string
  notes?: string
  created_at: string
  created_by?: string
}

export interface ComplianceStatsApi {
  total_frameworks: number
  total_controls: number
  overdue_controls: number
}

export interface FrameworkStatsApi {
  TotalControls: number
  Implemented: number
  Partial: number
  NotImplemented: number
  NotApplicable: number
  NotAssessed: number
}

// ============================================
// FRAMEWORK HOOKS
// ============================================

/**
 * The frameworks with each one's stats in the same answer (include=stats),
 * so the framework cards send no request of their own.
 */
export const FRAMEWORKS_KEY = '/api/v1/compliance/frameworks?per_page=50&include=stats'

export function useFrameworks() {
  return useSWR<PaginatedResponse<ComplianceFrameworkApi>>(FRAMEWORKS_KEY, get, defaultConfig)
}

export function useFramework(id: string) {
  return useSWR<ComplianceFrameworkApi>(
    id ? `/api/v1/compliance/frameworks/${id}` : null,
    get,
    defaultConfig
  )
}

/** Every control of a framework, read page by page. */
export function useFrameworkControls(frameworkId: string) {
  return useSWR<AllPages<ComplianceControlApi>>(
    frameworkId ? `/api/v1/compliance/frameworks/${frameworkId}/controls?per_page=100` : null,
    (url: string) => fetchRegisterPages<ComplianceControlApi>(url),
    defaultConfig
  )
}

// ============================================
// ASSESSMENT HOOKS
// ============================================

export function assessmentsKey(frameworkId: string): string {
  return `/api/v1/compliance/assessments?framework_id=${frameworkId}&per_page=100`
}

/**
 * Every assessment of a framework's controls, read page by page and without a
 * cap: a control whose assessment is left out would read "Not implemented".
 */
export function useAssessments(frameworkId: string) {
  return useSWR<AllPages<ComplianceAssessmentApi>>(
    frameworkId ? assessmentsKey(frameworkId) : null,
    (url: string) => fetchRegisterPages<ComplianceAssessmentApi>(url, Infinity),
    defaultConfig
  )
}

export function useUpdateAssessment(controlId: string) {
  return useSWRMutation(
    `/api/v1/compliance/controls/${controlId}/assess`,
    (
      url: string,
      {
        arg,
      }: {
        arg: {
          framework_id: string
          status: ControlStatus
          /** Empty clears the stored value; left out keeps it. */
          priority?: Priority | ''
          owner?: string
          notes?: string
          due_date?: string
        }
      }
    ) => post(url, arg)
  )
}

// ============================================
// STATS HOOKS
// ============================================

export function useComplianceStats() {
  return useSWR<ComplianceStatsApi>('/api/v1/compliance/stats', get, defaultConfig)
}

// ============================================
// MAPPING HOOKS
// ============================================

export function useFindingControls(findingId: string) {
  return useSWR<{ data: ComplianceMappingApi[] }>(
    findingId ? `/api/v1/compliance/findings/${findingId}/controls` : null,
    get,
    defaultConfig
  )
}

export function useMapFindingToControl(findingId: string) {
  return useSWRMutation(
    `/api/v1/compliance/findings/${findingId}/controls`,
    (url: string, { arg }: { arg: { control_id: string; impact?: string } }) => post(url, arg)
  )
}

export function useAutoMapFinding(findingId: string) {
  return useSWRMutation(
    `/api/v1/compliance/findings/${findingId}/controls/auto-map`,
    (url: string) => post<{ created: ComplianceMappingApi[]; count: number }>(url, {})
  )
}

export function useUnmapFindingFromControl(findingId: string, mappingId: string) {
  return useSWRMutation(
    `/api/v1/compliance/findings/${findingId}/controls/${mappingId}`,
    (url: string) => del(url)
  )
}
