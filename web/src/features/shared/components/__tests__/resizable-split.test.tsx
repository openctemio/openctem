import { afterEach, describe, expect, it } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import { ResizableSplit } from '../resizable-split'

const KEY = 'test.split.width'

afterEach(() => {
  window.localStorage.clear()
})

function renderSplit() {
  return render(
    <ResizableSplit
      storageKey={KEY}
      defaultWidth={300}
      minWidth={200}
      handleLabel="Resize the tree"
      start={<div>tree</div>}
    >
      <div>detail</div>
    </ResizableSplit>
  )
}

describe('ResizableSplit', () => {
  it('resizes from the keyboard and remembers the width for this viewer', () => {
    const { unmount } = renderSplit()
    const handle = screen.getByRole('separator', { name: 'Resize the tree' })
    expect(handle).toHaveAttribute('aria-valuenow', '300')
    fireEvent.keyDown(handle, { key: 'ArrowRight' })
    expect(handle).toHaveAttribute('aria-valuenow', '316')
    expect(window.localStorage.getItem(KEY)).toBe('316')
    unmount()
    renderSplit()
    expect(screen.getByRole('separator')).toHaveAttribute('aria-valuenow', '316')
  })

  it('never goes under the narrowest width, and Enter restores the default', () => {
    renderSplit()
    const handle = screen.getByRole('separator')
    fireEvent.keyDown(handle, { key: 'Home' })
    expect(handle).toHaveAttribute('aria-valuenow', '200')
    fireEvent.keyDown(handle, { key: 'ArrowLeft' })
    expect(handle).toHaveAttribute('aria-valuenow', '200')
    fireEvent.keyDown(handle, { key: 'Enter' })
    expect(handle).toHaveAttribute('aria-valuenow', '300')
  })

  it('ignores a stored value that is not a width', () => {
    window.localStorage.setItem(KEY, 'wide')
    renderSplit()
    expect(screen.getByRole('separator')).toHaveAttribute('aria-valuenow', '300')
  })
})
