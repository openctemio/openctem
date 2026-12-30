'use client'

import useSWR from 'swr'
import useSWRMutation from 'swr/mutation'
import { get, post, put, del, patch } from '@/lib/api/client'
import { useRegisterPages } from '@/lib/api/use-register-pages'

// ============================================
// Types
// ============================================

export interface Simulation {
  id: string
  name: string
  description: string
  simulation_type: string
  status: string
  mitre_tactic: string
  mitre_technique_id: string
  mitre_technique_name: string
  target_assets: string[]
  config: Record<string, unknown>
  schedule_cron: string
  last_run_at: string | null
  total_runs: number
  last_result: string
  /** Share of runs a control detected: a fraction in 0..1, shown with formatRate. */
  detection_rate: number
  /** Share of runs a control prevented: a fraction in 0..1, shown with formatRate. */
  prevention_rate: number
  /** Running it now would send a check; only on the read of one simulation. */
  sends_traffic?: boolean
  tags: string[]
  created_at: string
  updated_at: string
}

export interface ControlTest {
  id: string
  name: string
  description: string
  framework: string
  control_id: string
  control_name: string
  category: string
  test_procedure: string
  expected_result: string
  status: string
  last_tested_at: string | null
  evidence: string
  notes: string
  risk_level: string
  linked_simulation_ids: string[]
  tags: string[]
  created_at: string
  updated_at: string
}

export interface FrameworkStats {
  framework: string
  total: number
  passed: number
  failed: number
  partial: number
  untested: number
  not_applicable: number
}

interface PaginatedResponse<T> {
  data: T[]
  total: number
  page: number
  per_page: number
  total_pages: number
}

// ============================================
// Simulation Hooks
// ============================================

/** Every simulation (up to REGISTER_ROW_CAP): the pages count, filter and average them in the browser. */
export function useSimulations(filters?: {
  type?: string
  status?: string
  search?: string
  /** When false, skip the request entirely (e.g. attack_simulation module disabled). Defaults true. */
  enabled?: boolean
}) {
  const params = new URLSearchParams()
  if (filters?.type) params.set('type', filters.type)
  if (filters?.status) params.set('status', filters.status)
  if (filters?.search) params.set('search', filters.search)
  params.set('per_page', '100')
  const url = `/api/v1/simulations?${params.toString()}`
  // A null key tells SWR not to fetch — avoids a guaranteed 403 (and its console
  // noise) on tenants without the attack_simulation module.
  const key = filters?.enabled === false ? null : url
  return useRegisterPages<Simulation>(key)
}

/** How many simulations test an ATT&CK technique and ended with one result. */
export interface SimulationTechniqueCount {
  tactic: string
  technique_id: string
  technique_name: string
  last_result: string
  count: number
}

/** Every simulation, counted by ATT&CK technique; nothing is asked while the module is off. */
export function useSimulationTechniqueCounts(enabled: boolean) {
  return useSWR<{ data: SimulationTechniqueCount[] }>(
    enabled ? '/api/v1/simulations/techniques' : null,
    get,
    { revalidateOnFocus: false }
  )
}

/** One run of a simulation (GET /simulations/{id}/runs, pentest:read). */
export interface SimulationRun {
  id: string
  status: string
  result: string
  /** One word (validation.simulation.observed.*). */
  detection: string
  prevention: string
  duration_ms: number
  started_at: string | null
  completed_at: string | null
}

/** A simulation's runs, newest first; null id skips the request. */
export function useSimulationRuns(id: string | null, page = 1) {
  return useSWR<PaginatedResponse<SimulationRun>>(
    id ? `/api/v1/simulations/${encodeURIComponent(id)}/runs?page=${page}&per_page=20` : null,
    get,
    { revalidateOnFocus: false }
  )
}

export function useSimulation(id: string) {
  return useSWR<Simulation>(id ? `/api/v1/simulations/${id}` : null, get)
}

export function useCreateSimulation() {
  return useSWRMutation(
    '/api/v1/simulations',
    (url: string, { arg }: { arg: Partial<Simulation> }) => post(url, arg)
  )
}

export function useUpdateSimulation(id: string) {
  return useSWRMutation(
    `/api/v1/simulations/${id}`,
    (url: string, { arg }: { arg: Partial<Simulation> }) => put(url, arg)
  )
}

export function useDeleteSimulation(id: string) {
  return useSWRMutation(`/api/v1/simulations/${id}`, (url: string) => del(url))
}

export function useRunSimulation() {
  return useSWRMutation('/api/v1/simulations/run', (_url: string, { arg }: { arg: string }) =>
    post<{ id: string; status: string; result: string; detection: string }>(
      `/api/v1/simulations/${arg}/run`,
      {}
    )
  )
}

// ============================================
// Control Test Hooks
// ============================================

/** Every control test (up to REGISTER_ROW_CAP), for the same reason. */
export function useControlTests(filters?: {
  framework?: string
  status?: string
  search?: string
  /** When false, skip the request (e.g. control_testing module disabled). Defaults true. */
  enabled?: boolean
}) {
  const params = new URLSearchParams()
  if (filters?.framework) params.set('framework', filters.framework)
  if (filters?.status) params.set('status', filters.status)
  if (filters?.search) params.set('search', filters.search)
  params.set('per_page', '100')
  const url = `/api/v1/control-tests?${params.toString()}`
  return useRegisterPages<ControlTest>(filters?.enabled === false ? null : url)
}

export function useControlTestStats() {
  return useSWR<FrameworkStats[]>('/api/v1/control-tests/stats', get, {
    revalidateOnFocus: false,
  })
}

export function useCreateControlTest() {
  return useSWRMutation(
    '/api/v1/control-tests',
    (url: string, { arg }: { arg: Partial<ControlTest> }) => post(url, arg)
  )
}

export function useRecordControlTestResult(id: string) {
  return useSWRMutation(
    `/api/v1/control-tests/${id}/result`,
    (url: string, { arg }: { arg: { status: string; evidence: string; notes: string } }) =>
      patch(url, arg)
  )
}

export function useDeleteControlTest(id: string) {
  return useSWRMutation(`/api/v1/control-tests/${id}`, (url: string) => del(url))
}
