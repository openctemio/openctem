import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { TooltipProvider } from '@/components/ui/tooltip'
import { InventoryHiddenChip } from '../inventory-hidden-chip'

describe('InventoryHiddenChip', () => {
  it('states the rule without a number and offers Show and a Review link', async () => {
    const onShowAll = vi.fn()
    render(
      <TooltipProvider>
        <InventoryHiddenChip onShowAll={onShowAll} />
      </TooltipProvider>
    )
    expect(screen.getByTestId('inventory-hidden-chip')).toHaveTextContent('Confirmed assets only')
    // Not dismissible: the only button shows everything.
    expect(screen.getAllByRole('button')).toHaveLength(1)
    await userEvent.click(screen.getByRole('button', { name: 'Show' }))
    expect(onShowAll).toHaveBeenCalledTimes(1)
    expect(screen.getByRole('link', { name: 'Review' })).toHaveAttribute(
      'href',
      '/attack-surface/review'
    )
  })
})
