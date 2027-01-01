import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import type { Finding } from '@/features/findings'
vi.mock('@/features/findings/components/lifecycle/finding-sub-status', () => ({
  FindingSubStatus: () => null,
}))

import { FindingPhoneCard } from '../finding-phone-card'

const finding = {
  id: 'f1',
  title: 'Outdated PHP',
  severity: 'high',
  status: 'new',
  priorityClass: 'P1',
  observation: 'stale',
  lastSeenAt: '2026-11-05T09:00:00Z',
  tags: [],
  assets: [],
} as unknown as Finding

const selection = { selectable: false, selected: false, onSelectedChange: vi.fn() }

describe('FindingPhoneCard, not seen', () => {
  it('says since when', () => {
    render(
      <FindingPhoneCard finding={finding} selection={selection} onOpen={vi.fn()} menu={null} />
    )
    expect(screen.getByText(/^Not seen since .*2026/)).toBeInTheDocument()
  })
})
