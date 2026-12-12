import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }))
vi.mock('sonner', () => ({ toast }))

import { ReviewStep } from '../create-group/review-step'
import { DEFAULT_CREATE_GROUP_FORM } from '../create-group/types'

describe('create group review', () => {
  beforeEach(() => vi.clearAllMocks())

  it('shows no "0 total" when the members come from a rule', () => {
    render(
      <ReviewStep
        data={{
          ...DEFAULT_CREATE_GROUP_FORM,
          name: 'Lab hosts',
          rule: { ...DEFAULT_CREATE_GROUP_FORM.rule, domainsText: 'example.com' },
        }}
        ungroupedAssets={[]}
      />
    )
    expect(screen.getByTestId('review-members')).toBeInTheDocument()
    // The rule's preview counted its matches; a "0 total" beside it is wrong.
    expect(screen.queryByText('0 total')).not.toBeInTheDocument()
    expect(screen.queryByText('Assets summary')).not.toBeInTheDocument()
  })

  it('still counts a group with hand-picked assets only', () => {
    render(
      <ReviewStep data={{ ...DEFAULT_CREATE_GROUP_FORM, name: 'Empty' }} ungroupedAssets={[]} />
    )
    expect(screen.getByText('0 total')).toBeInTheDocument()
    expect(screen.getByText('No assets will be added to this group')).toBeInTheDocument()
  })
})
