import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import { formatDateTime } from '@/lib/app-locale'
import { GateLabel, PipelineStatusBadge } from '../components/ci-pipeline-cells'

const at = '2026-10-04T10:00:00Z'

describe('gate of a pipeline without a default-branch result', () => {
  it('names the branch of the newest result, passed or failed', () => {
    render(
      <GateLabel gate="none" other={{ gate: 'failing', branch: 'master', request: false, at }} />
    )
    expect(screen.getByText('Failing on master')).toHaveClass('text-destructive')
    expect(screen.getByText('Failing on master')).toHaveAttribute(
      'title',
      `No result for the default branch yet. This one is from ${formatDateTime(new Date(at))}.`
    )
    render(
      <GateLabel gate="none" other={{ gate: 'passing', branch: 'trunk', request: false, at }} />
    )
    expect(screen.getByText('Passing on trunk')).toBeInTheDocument()
  })

  it('says that a result is a merge request’s', () => {
    render(
      <GateLabel gate="none" other={{ gate: 'failing', branch: 'fix/a', request: true, at }} />
    )
    expect(screen.getByText('Failing on a merge request')).toBeInTheDocument()
  })

  it('says that a tag’s result is on no branch, without an empty name', () => {
    render(<GateLabel gate="none" other={{ gate: 'failing', branch: '', request: false, at }} />)
    expect(screen.getByText('Failing on a run without a branch')).toHaveClass('text-destructive')
    render(<GateLabel gate="none" other={{ gate: 'passing', request: false, at }} />)
    expect(screen.getByText('Passing on a run without a branch')).toBeInTheDocument()
  })

  it('keeps the default branch’s own result, and "No gate yet" without any', () => {
    render(
      <GateLabel gate="passing" other={{ gate: 'failing', branch: 'x', request: false, at }} />
    )
    expect(screen.getByText('Passing')).toBeInTheDocument()
    render(<GateLabel gate="none" />)
    expect(screen.getByText('No gate yet')).toBeInTheDocument()
  })

  it('is green only when the default branch was judged', () => {
    const { container, rerender } = render(<PipelineStatusBadge status="fresh" />)
    const green = container.innerHTML
    rerender(<PipelineStatusBadge status="fresh" defaultUnjudged />)
    expect(container.innerHTML).not.toBe(green)
    // The two signs never share their words.
    expect(screen.queryByText('Fresh')).not.toBeInTheDocument()
    expect(screen.getByText('No default-branch result')).toBeInTheDocument()
  })
})
