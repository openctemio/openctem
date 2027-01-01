import { render } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import { BreakAtSlashes, CodeBlock } from '../code-block'

const COMMAND =
  'claude mcp add --scope user openctem https://ctem.example.com/api/v1/mcp\n  --transport http'

/** The pieces a line may break between. */
function pieces(pre: Element) {
  return pre.innerHTML.split(/<wbr[^>]*>/)
}

describe('BreakAtSlashes', () => {
  it('breaks after a slash only, never between two, and keeps the text', () => {
    const url = 'https://ctem-1.example.com:8443/api/v1/mcp/'
    const { container } = render(
      <pre>
        <BreakAtSlashes>{url}</BreakAtSlashes>
      </pre>
    )
    const pre = container.querySelector('pre')!
    expect(pieces(pre)).toEqual(['https://', 'ctem-1.example.com:8443/', 'api/', 'v1/', 'mcp/'])
    expect(pre.textContent).toBe(url)
  })
})

describe('CodeBlock', () => {
  it('lets a command break after its spaces and nowhere else', () => {
    const { container } = render(<CodeBlock command>{COMMAND}</CodeBlock>)
    const pre = container.querySelector('pre')!
    expect(pieces(pre)).toEqual([
      'claude ',
      'mcp ',
      'add ',
      '--scope ',
      'user ',
      'openctem ',
      'https://ctem.example.com/api/v1/mcp\n  --transport ',
      'http',
    ])
    // whitespace-pre breaks at none of its own; a wider word scrolls inside.
    expect(pre).toHaveClass('whitespace-pre', 'overflow-auto')
    expect(pre.className).not.toMatch(/overflow-wrap|break-/)
  })

  it('lets the settings inside a command break between their parts', () => {
    const settings =
      `claude mcp add-json openctem '{"type":"http","url":"https://ctem-01.example.com/api/v1/mcp",` +
      `"oauth":{"scopes":"mcp:read mcp:work"}}'`
    const { container } = render(<CodeBlock command>{settings}</CodeBlock>)
    const pre = container.querySelector('pre')!
    // Each part fits a phone, and the name of a host stays whole.
    expect(Math.max(...pieces(pre).map((p) => p.length))).toBeLessThan(30)
    expect(pre.innerHTML).toContain('ctem-01.example.com/')
    expect(pre.textContent).toBe(settings)
  })

  it('lets the id at the end of an address break once, so it fits a phone', () => {
    const url = 'https://ctem.example.com/api/v1/mcp/o/7d1f3a52-0c4e-4b9a-9e63-2f8b5c6d1a07'
    const settings = `claude mcp add-json openctem '{"type":"http","url":"${url}"}'`
    const { container } = render(<CodeBlock command>{settings}</CodeBlock>)
    const pre = container.querySelector('pre')!
    expect(Math.max(...pieces(pre).map((p) => p.length))).toBeLessThan(30)
    expect(pieces(pre)).toContain('7d1f3a52-0c4e-4b9a-9e63-')
    expect(pre.textContent).toBe(settings)
  })

  it('keeps the text of a command as it is copied', () => {
    const { container } = render(<CodeBlock command>{COMMAND}</CodeBlock>)
    expect(container.querySelector('pre')!.textContent).toBe(COMMAND)
  })

  it('keeps the lines of a file whole', () => {
    const { container } = render(<CodeBlock>{'key: a long value'}</CodeBlock>)
    expect(container.querySelector('wbr')).toBeNull()
    expect(container.querySelector('pre')).toHaveClass('whitespace-pre')
  })
})
