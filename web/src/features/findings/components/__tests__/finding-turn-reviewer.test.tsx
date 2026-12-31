import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { FindingTurnLine, FindingTurnPerson } from '../finding-turn'

vi.mock('@/context/i18n-provider', () => ({
  useTranslation: () => ({
    t: (k: string, fallback?: string, vars?: Record<string, string | number>) =>
      (fallback ?? k).replace(/\{(\w+)\}/g, (_m, v) => String(vars?.[v] ?? '')),
  }),
}))

describe('turn line and reviewer', () => {
  it('names the reviewer when it is their turn', () => {
    render(<FindingTurnLine turn="check" reviewer={{ name: 'Lan Ng' }} />)
    expect(screen.getByText('Lan Ng, check')).toBeInTheDocument()
  })

  it('keeps the plain words without one, and on other turns', () => {
    render(
      <>
        <FindingTurnLine turn="check" />
        <FindingTurnLine turn="fix" reviewer={{ name: 'Lan Ng' }} />
      </>
    )
    expect(screen.getByText('Waiting for review')).toBeInTheDocument()
    expect(screen.getByText('Waiting for a fix')).toBeInTheDocument()
  })

  it('names the reviewer on a list row', () => {
    render(<FindingTurnPerson turn="check" reviewer={{ name: 'Lan Ng' }} />)
    expect(screen.getByText('Lan Ng, check')).toBeInTheDocument()
  })
})
