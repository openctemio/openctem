import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'

import { Steps } from '../components/steps'

const CANNOT = 'Tried something it cannot do'

describe('Steps', () => {
  it('says that data was read for a tool without a line of its own', () => {
    render(<Steps steps={[{ tool: 'a_tool_without_a_line', read: 3, total: 9 }]} />)
    expect(screen.getByRole('listitem')).toHaveTextContent('Read data: 3 of 9')
  })

  it('says that it could not be read when such a tool failed', () => {
    render(<Steps steps={[{ tool: 'a_tool_without_a_line', error: 'unavailable' }]} />)
    expect(screen.getByRole('listitem')).toHaveTextContent('Read data: could not be read')
  })

  it('says that it cannot do it when there is no such tool', () => {
    render(<Steps steps={[{ tool: 'no_such_tool', error: 'unknown_tool' }]} />)
    expect(screen.getByRole('listitem').textContent).toBe(CANNOT)
  })

  it.each([
    ['permission_denied', `${CANNOT}: no access`],
    ['ai_act_off', `${CANNOT}: could not be read`],
  ])('never says that a refused tool read data (%s)', (error, text) => {
    render(<Steps steps={[{ tool: 'a_tool_without_a_line', error }]} />)
    expect(screen.getByRole('listitem').textContent).toBe(text)
  })

  it('keeps the name of a known tool that was refused', () => {
    render(<Steps steps={[{ tool: 'list_findings', error: 'permission_denied' }]} />)
    expect(screen.getByRole('listitem').textContent).toBe('Read findings: no access')
  })
})
