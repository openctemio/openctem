import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { GuidedStep, GuidedSteps, useOpenStep } from '../guided-step'

function Steps({ done }: { done: boolean[] }) {
  const { stepProps, go } = useOpenStep(done)
  return (
    <GuidedSteps>
      {done.map((d, i) => (
        <GuidedStep
          key={i}
          as="li"
          n={i + 1}
          id={`s${i + 1}`}
          title={`Step ${i + 1}`}
          state={d ? 'done' : 'todo'}
          {...stepProps(i + 1)}
        >
          <button onClick={() => go(i + 2)}>Next of {i + 1}</button>
        </GuidedStep>
      ))}
    </GuidedSteps>
  )
}
const open = () =>
  screen
    .getAllByRole('button', { expanded: true })
    .map((b) => b.textContent)
    .join()

describe('GuidedStep', () => {
  it('without folding shows every step, with no button', () => {
    render(
      <GuidedStep n={1} id="a" title="Pair">
        content
      </GuidedStep>
    )
    expect(screen.getByText('content')).toBeInTheDocument()
    expect(screen.queryByRole('button')).toBeNull()
    expect(screen.getByRole('region', { name: 'Pair' })).toBeInTheDocument()
  })

  it('opens the first step that is not known to be done', () => {
    render(<Steps done={[true, false, true, false]} />)
    expect(open()).toBe('Step 2')
    expect(screen.getAllByRole('heading')).toHaveLength(4)
  })

  it('keeps the step the person opened when that makes everything done', async () => {
    const user = userEvent.setup()
    const { rerender } = render(<Steps done={[true, false, false]} />)
    await user.click(screen.getByRole('button', { name: /Step 3/ }))
    rerender(<Steps done={[true, true, true]} />)
    expect(open()).toBe('Step 3')
    await user.click(screen.getByRole('button', { name: /Step 3/ }))
    expect(screen.queryAllByRole('button', { expanded: true })).toHaveLength(0)
  })

  it('goes where the person goes, and on when a step gets done', async () => {
    const user = userEvent.setup()
    const { rerender } = render(<Steps done={[false, false, false]} />)
    await user.click(screen.getByRole('button', { name: 'Next of 1' }))
    expect(open()).toBe('Step 2')
    await user.click(screen.getByRole('button', { name: 'Step 1' }))
    expect(open()).toBe('Step 1')
    await user.click(screen.getByRole('button', { name: 'Step 1' }))
    expect(screen.queryByRole('button', { expanded: true })).toBeNull()
    rerender(<Steps done={[true, false, false]} />)
    expect(open()).toBe('Step 2')
  })
})
