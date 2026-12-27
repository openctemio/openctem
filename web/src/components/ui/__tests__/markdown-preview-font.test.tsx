import { describe, expect, it, vi } from 'vitest'
import { render } from '@testing-library/react'

vi.mock('next-themes', () => ({ useTheme: () => ({ resolvedTheme: 'light' }) }))
vi.mock('next/dynamic', () => ({ default: () => () => null }))

import { MarkdownPreview, MarkdownSteps } from '../markdown-editor'

/**
 * What the shared preview corrects of the renderer's stylesheet, for every
 * place that uses it. Browser spec 79 compares the drawn fonts.
 */
describe('the look of rendered markdown', () => {
  const frame = () =>
    render(<MarkdownPreview content="text" className="mine" />).container.firstElementChild

  it('has the page font for words and the mono font for code', () => {
    // Its own rules name the system's fonts.
    expect(frame()).toHaveClass(
      'mine',
      '[&_.wmde-markdown]:font-sans!',
      '[&_.wmde-markdown_:is(code,kbd,pre,samp,tt)]:font-mono!'
    )
  })

  it('is in the reading size, or in the size of the page around it', () => {
    expect(frame()).toHaveClass('text-read')
    const body = render(<MarkdownPreview content="text" size="body" />).container.firstElementChild
    expect(body).toHaveClass('text-body')
    expect(body).not.toHaveClass('text-read')
  })

  it('starts the lists of a long text where the steps start, with one space under headings', () => {
    const lists = '[&_.wmde-markdown_:is(ul,ol)]:ps-6!'
    const headings = '[&_.wmde-markdown>:is(h1,h2,h3,h4,h5,h6):not(:last-child)]:mb-2!'
    expect(frame()).toHaveClass(lists, headings)
    expect(render(<MarkdownSteps steps={['Open']} />).container.querySelector('ol')).toHaveClass(
      'ps-6'
    )
    const body = render(<MarkdownPreview content="text" size="body" />).container.firstElementChild
    expect(body).not.toHaveClass(lists)
  })

  it('puts the number of a step on the line of its text, in the same size', () => {
    const list = render(
      <MarkdownSteps steps={['Open the page', 'Send it']} />
    ).container.querySelector('ol')
    expect(list).toHaveClass('list-decimal', 'text-read')
    // An inside number stands on a line of its own above the text.
    expect(list).not.toHaveClass('list-inside')
    expect(list?.querySelectorAll('li')).toHaveLength(2)
  })

  it('keeps the numbers and bullets of a list, and leaves nested and task lists to the renderer', () => {
    // The reset takes the marks away; `!` would also undo the renderer's own.
    expect(frame()).toHaveClass(
      '[&_.wmde-markdown_ol]:list-decimal',
      '[&_.wmde-markdown_ul]:list-disc'
    )
  })
})
