import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

vi.mock('@/components/ui/markdown-editor', () => ({
  MarkdownPreview: ({ content }: { content: string }) => <div>{content}</div>,
}))

import { ActivityComposer } from '../activity-composer'

/**
 * The composer's action row held a 28 px "Internal" pill beside the 32 px
 * (36 px on a phone) "Send" button: one row of mixed control heights (layout
 * detector, finding page, 2026-12-19). The pill takes the dense control
 * height, the same scale as the small button.
 */
describe('ActivityComposer action row', () => {
  it('Internal is as high as Send', () => {
    render(<ActivityComposer entityKey="finding:1" viewerId="u1" onSend={vi.fn()} allowInternal />)
    const internal = screen.getByRole('button', { name: /Internal/ })
    const send = screen.getByRole('button', { name: /Send/ })
    for (const cls of ['h-control-dense', 'max-md:h-control-touch-dense']) {
      expect(internal.className).toContain(cls)
      expect(send.className).toContain(cls)
    }
    expect(internal.className).not.toMatch(/(^|\s)h-7(\s|$)/)
  })
})
