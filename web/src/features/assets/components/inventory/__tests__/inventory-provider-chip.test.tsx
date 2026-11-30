import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { TooltipProvider } from '@/components/ui/tooltip'
import { InventoryProviderChip } from '../inventory-provider-chip'

const renderChip = (count: number | undefined, onShow = () => {}) =>
  render(
    <TooltipProvider>
      <InventoryProviderChip count={count} onShow={onShow} />
    </TooltipProvider>
  )

// research/531: provider addresses leave the default list behind one chip.
describe('InventoryProviderChip', () => {
  it('renders nothing when there are none or the count is unknown', () => {
    renderChip(0)
    renderChip(undefined)
    expect(screen.queryByTestId('inventory-provider-chip')).toBeNull()
  })

  it('names the count in plain words and Show lists them', async () => {
    const onShow = vi.fn()
    renderChip(565, onShow)
    const chip = screen.getByTestId('inventory-provider-chip')
    expect(chip).toHaveTextContent('Provider addresses hidden (565)')
    await userEvent.click(screen.getByRole('button', { name: 'Show' }))
    expect(onShow).toHaveBeenCalledTimes(1)
  })

  it('is the shared solid filter token, not a dashed box, with its hint on the lock mark', () => {
    renderChip(65)
    const chip = screen.getByTestId('inventory-provider-chip')
    expect(chip.className).toContain('rounded-full')
    expect(chip.className).toContain('bg-muted/50')
    expect(chip.className).not.toContain('border-dashed')
    expect(chip).toHaveAttribute('data-locked', 'true')
    expect(screen.getByRole('img', { name: /shares with many organizations/ })).toBeInTheDocument()
  })

  it('once shown, says so and Hide goes back to the default list', async () => {
    const onHide = vi.fn()
    render(
      <TooltipProvider>
        <InventoryProviderChip shown onShow={() => {}} onHide={onHide} />
      </TooltipProvider>
    )
    const chip = screen.getByTestId('inventory-provider-chip')
    expect(chip).toHaveTextContent('Provider addresses shown')
    expect(screen.queryByRole('button', { name: 'Show' })).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'Hide' }))
    expect(onHide).toHaveBeenCalledTimes(1)
  })
})
