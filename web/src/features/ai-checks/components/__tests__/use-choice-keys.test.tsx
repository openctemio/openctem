import { useLayoutEffect } from 'react'
import { fireEvent, render } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

import { useChoiceKeys } from '../use-choice-keys'

function Screen({
  finding,
  enabled = true,
  choose,
}: {
  finding: string
  enabled?: boolean
  choose: (finding: string) => void
}) {
  useChoiceKeys({ '2': () => choose(finding) }, enabled)
  // The first moment the person can see this finding.
  useLayoutEffect(() => {
    fireEvent.keyDown(document.body, { key: '2' })
  }, [finding, enabled])
  return null
}

describe('useChoiceKeys', () => {
  it('a key pressed as the next finding appears is for that finding', () => {
    const choose = vi.fn()
    const { rerender } = render(<Screen finding="a" choose={choose} />)
    choose.mockClear()
    rerender(<Screen finding="b" choose={choose} />)
    expect(choose.mock.calls).toEqual([['b']])
  })

  it('a key works from the moment the choice is possible, and not after', () => {
    const choose = vi.fn()
    const { rerender } = render(<Screen finding="a" enabled={false} choose={choose} />)
    expect(choose).not.toHaveBeenCalled()
    rerender(<Screen finding="a" choose={choose} />)
    expect(choose.mock.calls).toEqual([['a']])
    rerender(<Screen finding="a" enabled={false} choose={choose} />)
    expect(choose).toHaveBeenCalledTimes(1)
  })
})
