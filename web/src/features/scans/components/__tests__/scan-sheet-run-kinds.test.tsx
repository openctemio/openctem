import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

import type { ScanConfig } from '@/lib/api/scan-types'
import { ScanConfigDetailSheet } from '../scan-config-detail-sheet'

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn() }),
  usePathname: () => '/scans',
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1' } }),
}))

const config = {
  id: 's1',
  name: 'Nightly',
  scan_type: 'single',
  schedule_type: 'manual',
  schedule_timezone: 'UTC',
  status: 'active',
  total_runs: 12,
  successful_runs: 6,
  failed_runs: 0,
  blocked_runs: 2,
  recent_runs: ['running', 'canceled', 'canceled'].map((status, i) => ({
    id: `r${i}`,
    status,
    created_at: '2026-09-01T10:00:00Z',
  })),
  created_at: '2026-09-01T10:00:00Z',
  updated_at: '2026-09-01T10:00:00Z',
} as unknown as ScanConfig

describe('the run figures of the scan panel', () => {
  it('name running and canceled runs apart, say other for the rest, and leave out zeros', () => {
    render(<ScanConfigDetailSheet config={config} onOpenChange={vi.fn()} onDelete={vi.fn()} />)
    const text = screen.getByLabelText('Key numbers').textContent ?? ''
    for (const part of [
      'Total runs12',
      'Successful6',
      'Blocked2',
      'Running1',
      'Canceled2',
      'Other1',
    ])
      expect(text).toContain(part)
    expect(text).not.toMatch(/Partial|Failed/)
  })

  it('take the success rate from the same runs as the counts', () => {
    const statuses = ['completed', 'completed', 'completed', 'failed']
    const late = {
      ...config,
      total_runs: 3,
      successful_runs: 3,
      blocked_runs: 0,
      recent_runs: statuses.map((status, i) => ({
        id: `r${i}`,
        status,
        created_at: '2026-09-01T10:00:00Z',
      })),
    } as unknown as ScanConfig
    render(<ScanConfigDetailSheet config={late} onOpenChange={vi.fn()} onDelete={vi.fn()} />)
    const text = screen.getByLabelText('Key numbers').textContent ?? ''
    expect(text).toContain('Failed1')
    expect(text).toContain('75%')
  })
})
