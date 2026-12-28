/** A failed read of the coverage says so; it is not "nothing to validate". */
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

vi.mock('../../api/use-validation-coverage', () => ({
  useValidationCoverage: () => ({
    data: undefined,
    error: new Error('boom'),
    isLoading: false,
    mutate: vi.fn(),
  }),
}))

import { ValidationCoverageCard } from '../validation-coverage-card'

describe('ValidationCoverageCard', () => {
  it('shows the failure instead of "No findings to validate yet"', () => {
    render(<ValidationCoverageCard />)
    expect(screen.getByText(/validation coverage/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument()
    expect(screen.queryByText('No findings to validate yet')).toBeNull()
  })
})
