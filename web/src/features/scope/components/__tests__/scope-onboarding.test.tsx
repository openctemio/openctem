/**
 * The empty In scope view: three steps, the add action, and the optional
 * Put out of scope link.
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { ScopeOnboarding, proofStepText } from '../scope-onboarding'

describe('ScopeOnboarding', () => {
  it('shows the three steps and says what found assets get meanwhile', () => {
    render(<ScopeOnboarding notDecided="Not decided: full checks" canAdd onAdd={() => {}} />)
    expect(screen.getAllByRole('listitem')).toHaveLength(3)
    expect(screen.getByText('Paste what you own')).toBeInTheDocument()
    expect(screen.getByText('Check the impact')).toBeInTheDocument()
    expect(screen.getByText('Done')).toBeInTheDocument()
    expect(screen.getByText(/found assets are Not decided: full checks\./)).toBeInTheDocument()
    expect(screen.queryByText(/light checks/)).not.toBeInTheDocument()
    expect(screen.queryByText(/refused/i)).not.toBeInTheDocument()
  })

  it('opens Add and Put out of scope', async () => {
    const user = userEvent.setup()
    const onAdd = vi.fn()
    const onExclude = vi.fn()
    render(<ScopeOnboarding canAdd onAdd={onAdd} onExclude={onExclude} />)
    await user.click(screen.getByRole('button', { name: 'Add what you own' }))
    await user.click(screen.getByRole('button', { name: 'Put out of scope' }))
    expect(onAdd).toHaveBeenCalledOnce()
    expect(onExclude).toHaveBeenCalledOnce()
  })

  it('offers no action the person may not take', () => {
    render(<ScopeOnboarding canAdd={false} onAdd={() => {}} />)
    expect(screen.queryByRole('button')).not.toBeInTheDocument()
  })

  it('names the DNS record only where the platform requires proof', () => {
    expect(proofStepText('platform_sensors')).toMatch(/DNS TXT/)
    expect(proofStepText('off')).toBe('')
    expect(proofStepText(undefined)).toBe('')
    render(<ScopeOnboarding activeProof="platform_sensors" canAdd onAdd={() => {}} />)
    expect(screen.getByText(/DNS TXT record/)).toBeInTheDocument()
  })
})
