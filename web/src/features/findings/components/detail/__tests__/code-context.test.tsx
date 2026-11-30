import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

let mobile = false
vi.mock('@/hooks/use-mobile', () => ({ useIsMobile: () => mobile }))

const { CodeContext } = await import('../code-context')

const CODE = Array.from({ length: 11 }, (_, i) => `line ${30 + i} value`).join('\n')

describe('CodeContext', () => {
  beforeEach(() => {
    mobile = false
  })

  it('numbers the lines from the window start and tints only the flagged row', () => {
    render(<CodeContext code={CODE} startLine={30} flagged={{ from: 35, to: 35 }} />)
    const rows = [...document.querySelectorAll('[data-line]')]
    expect(rows[0].getAttribute('data-line')).toBe('30')
    expect(rows).toHaveLength(11)
    const flagged = rows.filter((r) => r.getAttribute('data-flagged'))
    expect(flagged.map((r) => r.getAttribute('data-line'))).toEqual(['35'])
    expect(flagged[0].textContent).toContain('35')
  })

  it('marks the token by its column range (end exclusive)', () => {
    render(
      <CodeContext
        code={'const id = req.query.id'}
        startLine={9}
        flagged={{ from: 9, to: 9 }}
        marks={[{ line: 9, startCol: 12, endCol: 24, kind: 'source', label: '1' }]}
      />
    )
    expect(screen.getByTestId('code-context-token').textContent).toBe('req.query.id')
    expect(screen.getByLabelText('1 Source')).toBeInTheDocument()
  })

  it('finds the token in the line when there are no columns, and marks nothing when absent', () => {
    const { rerender } = render(
      <CodeContext
        code={'db.query(sql)'}
        startLine={22}
        flagged={{ from: 22, to: 22 }}
        marks={[{ line: 22, token: 'sql', kind: 'sink', label: '3' }]}
      />
    )
    expect(screen.getByTestId('code-context-token').textContent).toBe('sql')
    rerender(
      <CodeContext
        code={'db.query(sql)'}
        startLine={22}
        flagged={{ from: 22, to: 22 }}
        marks={[{ line: 22, token: 'nope', kind: 'sink', label: '3' }]}
      />
    )
    expect(screen.queryByTestId('code-context-token')).toBeNull()
    expect(document.querySelector('[data-flagged="true"]')).not.toBeNull()
  })

  it('scrolls long lines inside the block, never the page', () => {
    render(<CodeContext code={'x'.repeat(500)} startLine={1} flagged={{ from: 1, to: 1 }} />)
    expect(screen.getByTestId('code-context-scroll').className).toContain('overflow-x-auto')
    expect(document.querySelector('[data-line]')?.className).toContain('whitespace-pre')
  })

  it('shows hostile code as text', () => {
    render(
      <CodeContext
        code={'<img src=x onerror=alert(1)>'}
        startLine={1}
        flagged={{ from: 1, to: 1 }}
      />
    )
    expect(document.querySelector('img')).toBeNull()
  })

  it('on a phone collapses to the flagged line plus two, with Show more and Show less', async () => {
    mobile = true
    render(<CodeContext code={CODE} startLine={30} flagged={{ from: 35, to: 35 }} />)
    expect(document.querySelectorAll('[data-line]')).toHaveLength(5)
    await userEvent.click(screen.getByRole('button', { name: 'Show more' }))
    expect(document.querySelectorAll('[data-line]')).toHaveLength(11)
    await userEvent.click(screen.getByRole('button', { name: 'Show less' }))
    expect(document.querySelectorAll('[data-line]')).toHaveLength(5)
  })

  it('shows everything on desktop, without a toggle', () => {
    render(<CodeContext code={CODE} startLine={30} flagged={{ from: 35, to: 35 }} />)
    expect(screen.queryByRole('button')).toBeNull()
  })
})
