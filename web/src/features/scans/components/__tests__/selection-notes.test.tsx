import { render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  Can: ({ children }: { children: React.ReactNode }) => <>{children}</>,
}))
vi.mock('@/features/assets/components/selection', () => ({
  SelectionLine: () => <span>Tag: env:prod</span>,
  useSelectionLabels: () => ({ summary: () => 'Tag: env:prod' }),
}))

import type { ScanConfig } from '@/lib/api/scan-types'
import type { ScanRun } from '@/lib/api/scan-workflow-types'
import { EmptySelectionNote, RunSelectionFacts, ScanSelectionFacts } from '../selection-notes'

const rule = { v: 1, filter: { field: 'tag', op: 'in', value: ['env:prod'] } }

describe('scan selection notes', () => {
  it('says since when nothing matches, and nothing otherwise', () => {
    const { rerender } = render(<EmptySelectionNote config={{} as ScanConfig} />)
    expect(screen.queryByTestId('selection-empty-since')).toBeNull()
    rerender(
      <EmptySelectionNote
        config={{ asset_selection_empty_since: '2026-01-02T03:04:05Z' } as ScanConfig}
      />
    )
    expect(screen.getByTestId('selection-empty-since')).toHaveTextContent(/^Matched nothing since /)
  })

  it('names the person whose view the runs use', () => {
    render(
      <ScanSelectionFacts
        config={{ asset_selection: rule, created_by_name: 'An' } as unknown as ScanConfig}
      />
    )
    expect(screen.getByTestId('scan-selection')).toHaveTextContent(
      'Only assets that An may see are scanned'
    )
  })

  it('shows what a run did with the rule in numbers', () => {
    render(
      <RunSelectionFacts
        run={{ selection: { rule, matched: 2, withheld: 1, archived: 0 } } as unknown as ScanRun}
      />
    )
    expect(screen.getByText('2 assets matched')).toBeInTheDocument()
    expect(screen.getByText(/^1 left out/)).toBeInTheDocument()
    expect(screen.queryByText(/archived/)).toBeNull()
  })
})
