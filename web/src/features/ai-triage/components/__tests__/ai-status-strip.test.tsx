import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

import type { AIMaskingPolicy } from '../../api/use-ai-masking'
import { AIStatusStrip } from '../ai-status-strip'

const masking = (real_data: boolean): AIMaskingPolicy => ({
  classes: ['hosts', 'ips', 'emails'].map((c) => ({ class: c, masked: true })),
  mask_subdomain_labels: false,
  terms: [],
  max_terms: 200,
  connection: { id: 'own', may_have_real_data: true, real_data, real_secrets: false },
})

// API docs: specs/ai-masking-per-connection.md
describe('AI settings at a glance, masking', () => {
  const tile = () => screen.getByRole('button', { name: /Masked data kinds/ })

  it('counts nothing as masked while the model in use gets real data', () => {
    const { rerender } = render(<AIStatusStrip masking={masking(false)} onTab={vi.fn()} />)
    expect(tile()).toHaveTextContent('3/3')
    rerender(<AIStatusStrip masking={masking(true)} onTab={vi.fn()} />)
    expect(tile()).toHaveTextContent('0/3')
    expect(tile()).toHaveTextContent('real data is on')
  })

  it('says neither Off nor 0 for the usage and automatic triage that were not read', () => {
    const { rerender } = render(<AIStatusStrip masking={masking(false)} onTab={vi.fn()} />)
    expect(screen.getByRole('button', { name: /This month/ })).toHaveTextContent('—')
    expect(screen.getByRole('button', { name: /Automatic triage/ })).toHaveTextContent('—')
    expect(screen.getAllByTitle('You do not have the permission to view AI triage.')).toHaveLength(
      2
    )
    rerender(<AIStatusStrip configFailed masking={masking(false)} onTab={vi.fn()} />)
    expect(screen.getAllByTitle('Could not read these numbers.')).toHaveLength(2)
  })
})
