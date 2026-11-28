import path from 'node:path'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import { HintText } from '../hint-text'

// The tooltip measures its content (jsdom has no ResizeObserver).
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const SRC = path.resolve(__dirname, '../../..')

function sources(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    if (name === '__tests__' || name === 'node_modules') continue
    const p = path.join(dir, name)
    if (statSync(p).isDirectory()) sources(p, out)
    else if (/\.tsx?$/.test(name) && !/\.test\.tsx?$/.test(name)) out.push(p)
  }
  return out
}

describe('HintText', () => {
  it('is one button: the text, an info icon, and the hint for assistive technology', () => {
    render(
      <HintText hint="Another approver must decide." srHint="Another approver must decide.">
        Your request
      </HintText>
    )
    const b = screen.getByRole('button', { name: /Your request/ })
    expect(b).toHaveAttribute('type', 'button')
    expect(b).toHaveAttribute('data-variant', 'link')
    expect(b).toHaveTextContent('Another approver must decide.')
    expect(b.querySelector('[data-slot="hint-text-icon"]')).not.toBeNull()
    expect(b.className).not.toMatch(/underline|decoration-dotted/)
  })

  it('a tap opens the hint and a second tap closes it', () => {
    render(<HintText hint="Why it is so">Changed</HintText>)
    const b = screen.getByRole('button', { name: 'Changed' })
    fireEvent.pointerDown(b, { pointerType: 'touch' })
    fireEvent.click(b)
    expect(screen.getAllByText('Why it is so').length).toBeGreaterThan(0)
    expect(b).toHaveAttribute('data-state', expect.stringMatching(/open/))
    fireEvent.pointerDown(b, { pointerType: 'touch' })
    fireEvent.click(b)
    expect(b).toHaveAttribute('data-state', 'closed')
  })
})

/**
 * A dotted underline reads as a broken link, and a phone cannot hover to find
 * out it is not one. Text that explains itself is HintText (an info icon as
 * the affordance); no other text is drawn dotted-underlined.
 */
describe('no dotted-underlined text', () => {
  it('no source styles text with a dotted underline', () => {
    const hits = sources(SRC).filter((p) =>
      /\bdecoration-dotted\b|text-decoration-style:\s*dotted/.test(readFileSync(p, 'utf8'))
    )
    expect(hits.map((p) => path.relative(SRC, p))).toEqual([])
  }, 60_000)
})
