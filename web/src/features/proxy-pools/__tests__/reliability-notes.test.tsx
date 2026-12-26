import { afterEach, describe, expect, it } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'

import { ReliabilityNotes } from '../components/reliability-notes'
import { reliabilityNotes } from '../lib/health-summary'
import type { ProxyEndpoint, ProxyPool } from '../types'

const NOW = Date.parse('2026-12-18T12:00:00Z')

function endpoint(id: string, over: Partial<ProxyEndpoint['health']> = {}, enabled = true) {
  return {
    id,
    scheme: 'http',
    host: '198.51.100.10',
    port: 3128,
    label: '',
    priority: 0,
    enabled,
    has_credentials: false,
    health: {
      state: 'healthy',
      score: 0.9,
      consecutive_failures: 0,
      ok_total: 100,
      fail_total: 2,
      handshake_ms_p95: 120,
      last_error: '',
      last_ok_at: null,
      last_failure_at: null,
      quarantined_until: null,
      last_quarantined_at: null,
      ...over,
    },
  } satisfies ProxyEndpoint
}

function pool(over: Partial<ProxyPool> = {}): ProxyPool {
  return {
    id: 'p1',
    name: 'Exit',
    description: '',
    enabled: true,
    is_default: true,
    strategy: 'sticky',
    revision: 1,
    assigned_sensors: 0,
    carries: 'public',
    carries_confirmed: false,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-01T00:00:00Z',
    endpoints_text: '',
    endpoints: [endpoint('a'), endpoint('b')],
    ...over,
  }
}

afterEach(cleanup)

describe('reliabilityNotes', () => {
  it('says nothing for a healthy pool with failover and clean jobs', () => {
    expect(
      reliabilityNotes(pool({ recent_jobs: { window_hours: 24, total: 40, faulted: 0 } }), NOW)
    ).toBeNull()
  })

  it('reports a single proxy as no failover (disabled proxies do not count)', () => {
    const n = reliabilityNotes(pool({ endpoints: [endpoint('a'), endpoint('b', {}, false)] }), NOW)
    expect(n?.singleProxy).toBe(true)
  })

  it('reports jobs that lost hosts even when every proxy reads healthy', () => {
    const n = reliabilityNotes(
      pool({ recent_jobs: { window_hours: 24, total: 30, faulted: 10 } }),
      NOW
    )
    expect(n).toMatchObject({ faultedJobs: 10, totalJobs: 30, windowHours: 24 })
  })

  it('counts proxies quarantined in the window that are back now', () => {
    const n = reliabilityNotes(
      pool({
        endpoints: [
          endpoint('a', { last_quarantined_at: '2026-12-18T09:00:00Z' }),
          // Quarantined now: the state already says so.
          endpoint('b', {
            state: 'quarantined',
            last_quarantined_at: '2026-12-18T11:00:00Z',
            quarantined_until: '2026-12-18T13:00:00Z',
          }),
          // Outside the window.
          endpoint('c', { last_quarantined_at: '2026-12-16T09:00:00Z' }),
        ],
      }),
      NOW
    )
    expect(n?.recentlyQuarantined).toBe(1)
  })

  it('says nothing for a disabled pool', () => {
    expect(
      reliabilityNotes(
        pool({ enabled: false, recent_jobs: { window_hours: 24, total: 3, faulted: 3 } }),
        NOW
      )
    ).toBeNull()
  })
})

describe('ReliabilityNotes', () => {
  it('shows the faulted jobs and the single-proxy warning', () => {
    render(
      <ReliabilityNotes
        pool={pool({
          endpoints: [endpoint('a', { last_quarantined_at: new Date().toISOString() })],
          recent_jobs: { window_hours: 24, total: 30, faulted: 10 },
        })}
      />
    )
    expect(screen.getByText('Scans through this pool are missing hosts')).toBeTruthy()
    expect(screen.getByTestId('pool-reliability-faulted').textContent).toBe(
      '10 of 30 jobs in the last 24 hours could not reach some hosts through these proxies.'
    )
    expect(screen.getByTestId('pool-reliability-quarantined').textContent).toContain(
      '1 proxy was taken out for failing'
    )
    expect(screen.getByTestId('pool-reliability-single')).toBeTruthy()
  })

  it('renders nothing for a pool with nothing to say', () => {
    const { container } = render(<ReliabilityNotes pool={pool()} />)
    expect(container.textContent).toBe('')
  })
})
