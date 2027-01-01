import { describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'

vi.mock('@/features/ai-access', () => ({ useOwnAccess: () => ({ data: undefined }) }))

import { ProblemCard } from '../components/problem-card'

describe('ProblemCard, no credit', () => {
  it('says what happened, who can fix it, and asks again', () => {
    const again = vi.fn()
    render(
      <ProblemCard
        problem={{ code: 'no_credit', counted: false }}
        canConfigure={false}
        onAgain={again}
      />
    )
    expect(screen.getByText('The AI service has no credit')).toBeTruthy()
    expect(screen.getByText(/An administrator of your organization can add credit/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Ask again' }))
    expect(again).toHaveBeenCalled()
  })

  it('links an administrator to the provider settings', () => {
    render(<ProblemCard problem={{ code: 'no_credit' }} canConfigure />)
    expect(screen.getByRole('link', { name: 'AI provider' }).getAttribute('href')).toBe(
      '/settings/ai?tab=provider'
    )
  })

  it('points at the platform administrator for the platform account', () => {
    render(<ProblemCard problem={{ code: 'platform_no_credit' }} canConfigure />)
    expect(screen.getByText(/A platform administrator can add credit/)).toBeTruthy()
    expect(screen.queryByRole('link')).toBeNull()
  })
})
