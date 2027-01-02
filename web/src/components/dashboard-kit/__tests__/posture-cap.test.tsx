/** The dashboard posture widget says why a grade is held down. */
import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import { PostureViz } from '../posture-viz'
import type { PostureResult } from '../types'

const result: PostureResult = {
  shape: 'posture',
  score: 79,
  grade: 'C',
  assets: 40,
  fix_steps: 0,
  categories: [],
}

describe('PostureViz', () => {
  it('links the reason next to the grade', () => {
    render(<PostureViz result={{ ...result, cap_count: 2 }} />)
    expect(
      screen.getByRole('link', { name: 'At most C while 2 critical exposures are open' })
    ).toHaveAttribute('href', '/attack-surface/exposures?severity=critical&monitoring=all')
  })

  it('says B and links the high exposures', () => {
    render(
      <PostureViz
        result={{
          ...result,
          score: 89,
          grade: 'B',
          cap_reason: 'open_high_exposures',
          cap_count: 3,
        }}
      />
    )
    expect(
      screen.getByRole('link', { name: 'At most B while 3 high exposures are open' })
    ).toHaveAttribute('href', '/attack-surface/exposures?severity=high&monitoring=all')
    expect(screen.queryByText(/At most C while/)).toBeNull()
  })

  it('says nothing without a cap', () => {
    render(<PostureViz result={result} />)
    expect(screen.queryByText(/At most C while/)).toBeNull()
  })
})
