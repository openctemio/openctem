import { describe, expect, it, vi } from 'vitest'
import { render } from '@testing-library/react'
import { ExposurePhoneCard } from '../exposure-phone-card'
import type { ExposureEvent } from '@/lib/api/exposure-types'

const exposure = {
  id: 'e1',
  event_type: 'port_open',
  severity: 'high',
  state: 'active',
  title: 'Port 22 open',
  fingerprint: 'fp',
  source: 'nmap',
  first_seen_at: '2026-01-01T00:00:00Z',
  last_seen_at: '2026-01-02T00:00:00Z',
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-02T00:00:00Z',
} as unknown as ExposureEvent

describe('ExposurePhoneCard colour', () => {
  it('shows severity and state as the shared badges', () => {
    const { container } = render(
      <ExposurePhoneCard
        exposure={exposure}
        selection={{ selectable: false, selected: false, onSelectedChange: vi.fn() }}
        actions={null}
        onOpen={vi.fn()}
      />
    )
    expect(container.querySelector('[data-slot="severity-badge"]')).not.toBeNull()
    expect(container.querySelector('[data-slot="status-lozenge"]')).not.toBeNull()
  })
})
