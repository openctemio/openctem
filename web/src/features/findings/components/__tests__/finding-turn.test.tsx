import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { FindingTurnLine, FindingTurnPerson } from '../finding-turn'

describe('FindingTurnLine', () => {
  it.each([
    ['check', 'Waiting for review'],
    ['fix', 'Waiting for a fix'],
    ['approver', 'Waiting for approval'],
    ['platform', 'Being retested'],
  ])('%s reads "%s"', (turn, text) => {
    render(<FindingTurnLine turn={turn} />)
    expect(screen.getByText(text)).toBeInTheDocument()
  })

  it.each([undefined, '', 'none', 'reporter'])(
    'says nothing for %s: nobody, or a value this version does not know',
    (turn) => {
      const { container } = render(<FindingTurnLine turn={turn} />)
      expect(container).toBeEmptyDOMElement()
    }
  )
})

describe('FindingTurnPerson', () => {
  it('names the fixer with what they do', () => {
    render(<FindingTurnPerson turn="fix" fixer={{ name: 'Sam Rivera' }} />)
    expect(screen.getByText('Sam Rivera, fix')).toBeInTheDocument()
  })

  it('says that nobody fixes it yet', () => {
    render(<FindingTurnPerson turn="fix" />)
    expect(screen.getByText('No assignee yet')).toBeInTheDocument()
  })

  it('does not call a fixer without a name nobody', () => {
    render(<FindingTurnPerson turn="fix" fixer={{ name: '' }} />)
    expect(screen.getByText('Waiting for a fix')).toBeInTheDocument()
    expect(screen.queryByText('No assignee yet')).toBeNull()
  })

  it('never names the fixer when somebody has to check', () => {
    render(<FindingTurnPerson turn="check" fixer={{ name: 'Sam Rivera' }} />)
    expect(screen.getByText('Waiting for review')).toBeInTheDocument()
    expect(screen.queryByText(/Sam Rivera/)).toBeNull()
  })

  it('is empty when it is nobody’s turn', () => {
    const { container } = render(<FindingTurnPerson turn="none" fixer={{ name: 'Sam Rivera' }} />)
    expect(container).toBeEmptyDOMElement()
  })
})
