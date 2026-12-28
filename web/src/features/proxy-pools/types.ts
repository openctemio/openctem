/**
 * Sensor proxy pools: the wire shapes of /api/v1/proxy-pools. Credentials are
 * write-only: no response carries them, `endpoints_text` shows them as the
 * mask.
 */

export type ProxyStrategy = 'sticky' | 'priority'
export type ProxyHealthState = 'healthy' | 'probation' | 'quarantined'
/** Where a pool leads: out to the internet, or into the organization's network too. */
export type ProxyReach = 'public' | 'all'
export type ProxyAssignmentMode = 'inherit' | 'direct' | 'pool'

export interface ProxyEndpointHealth {
  state: ProxyHealthState
  /** 0 to 1. */
  score: number
  consecutive_failures: number
  ok_total: number
  fail_total: number
  /** Null before the first measured connection. */
  handshake_ms_p95: number | null
  last_error: string
  last_ok_at: string | null
  last_failure_at: string | null
  quarantined_until: string | null
  /** When the proxy was last quarantined, also after it came back. */
  last_quarantined_at?: string | null
}

export interface ProxyEndpoint {
  id: string
  scheme: 'http' | 'https' | 'socks5' | 'socks5h'
  host: string
  port: number
  label: string
  priority: number
  enabled: boolean
  has_credentials: boolean
  credentials_updated_at?: string | null
  health: ProxyEndpointHealth
}

export interface ProxyPool {
  id: string
  name: string
  description: string
  enabled: boolean
  is_default: boolean
  strategy: ProxyStrategy
  revision: number
  assigned_sensors: number
  /** Which targets the pool carries for a sensor it is chosen for. */
  carries: ProxyReach
  /** False until a person said where the pool leads. */
  carries_confirmed: boolean
  carries_confirmed_at?: string | null
  created_at: string
  updated_at: string
  endpoints_text: string
  endpoints: ProxyEndpoint[]
  /** The pool's jobs that ended in the last window_hours; absent when unknown. */
  recent_jobs?: ProxyPoolRecentJobs
}

/** A pool's recently ended jobs, and those that lost hosts to proxy faults. */
export interface ProxyPoolRecentJobs {
  window_hours: number
  total: number
  faulted: number
}

export interface ProxyPoolList {
  items: ProxyPool[]
}

export interface CreateProxyPoolRequest {
  name: string
  description?: string
  strategy?: ProxyStrategy
  enabled?: boolean
  is_default?: boolean
  carries?: ProxyReach
  endpoints_text?: string
}

export interface UpdateProxyPoolRequest {
  name?: string
  description?: string
  strategy?: ProxyStrategy
  enabled?: boolean
  is_default?: boolean
  carries?: ProxyReach
}

export interface UpdateProxyEndpointRequest {
  enabled?: boolean
  reset_health?: boolean
}

export interface ProxyAssignment {
  sensor_id: string
  mode: ProxyAssignmentMode
  pool_id?: string | null
}

export interface ProxyAssignmentList {
  items: ProxyAssignment[]
}

export interface SetProxyAssignmentRequest {
  mode: ProxyAssignmentMode
  pool_id?: string
}

/** Why a proxy test failed for one endpoint. */
export type ProxyTestClass =
  'proxy_down' | 'proxy_auth' | 'target_unreachable' | 'target_refused' | 'echo_failed'

export type ProxyTestStatus =
  'pending' | 'running' | 'completed' | 'failed' | 'canceled' | 'expired'

export interface ProxyTestStartRequest {
  /** 1 to 3 online sensors of the organization that report proxy.test@1. */
  sensor_ids: string[]
}

export interface ProxyTestStarted {
  sensor_id: string
  sensor_name: string
  command_id: string
}

export interface ProxyTestStartResponse {
  items: ProxyTestStarted[]
}

/** One endpoint's result of a test (no credentials; the address is scheme://host:port). */
export interface ProxyTestEndpointResult {
  endpoint_id: string
  address: string
  ok: boolean
  class?: ProxyTestClass
  handshake_ms: number
  /** The address the platform's echo saw through the proxy. */
  exit_ip?: string
  /** IP families the proxy carried. */
  families?: ('v4' | 'v6')[]
  /** True for a proxy that carries 443 and refuses other ports; absent when not decided. */
  port_restricted?: boolean
  error?: string
}

/** One sensor's test. */
export interface ProxyTestOutcome {
  command_id: string
  sensor_id: string
  sensor_name: string
  status: ProxyTestStatus
  error?: string
  finished_at?: string
  results: ProxyTestEndpointResult[]
}

export interface ProxyTestResultsResponse {
  items: ProxyTestOutcome[]
}

/** Where a scanner address comes from (only addresses the platform observed). */
export type ScannerAddressKind = 'proxy_exit' | 'sensor' | 'platform'

export interface ScannerAddress {
  /** An IP address, or a CIDR for a published platform range. */
  address: string
  /** The address as a prefix (/32 or /128 for one address). */
  cidr: string
  kind: ScannerAddressKind
  private: boolean
  pool_id?: string
  pool_name?: string
  endpoint_id?: string
  endpoint_label?: string
  sensor_id?: string
  sensor_name?: string
  region?: string
  last_seen_at?: string | null
}

export interface ScannerAddressList {
  items: ScannerAddress[]
  /** Unique prefixes, sorted. */
  cidrs: string[]
}
