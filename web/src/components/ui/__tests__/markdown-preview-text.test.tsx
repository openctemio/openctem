/**
 * A text written by a person or an AI reaches the screen whole: its line
 * breaks, what stands between angle brackets, and definitions nothing uses.
 * An uploaded Markdown file keeps the ordinary reading of Markdown.
 */

import { describe, expect, it, vi } from 'vitest'
import { render } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

// next/dynamic loads the renderer later; the test renders the real one at once.
vi.mock('next/dynamic', async () => {
  const { default: MDEditor } = await import('@uiw/react-md-editor')
  return { default: () => MDEditor.Markdown }
})

import { MarkdownEditor, MarkdownPreview } from '../markdown-editor'

function preview(content: string, file?: boolean): HTMLElement {
  const { container } = render(<MarkdownPreview content={content} file={file} />)
  return container.querySelector<HTMLElement>('.wmde-markdown')!
}

const paragraphs = (el: HTMLElement) => Array.from(el.querySelectorAll('p'), (p) => p.textContent)

describe('line breaks', () => {
  it('keeps a single line break', () => {
    expect(preview('a\nb').querySelectorAll('br')).toHaveLength(1)
  })

  it('keeps the breaks of a text with Windows line ends', () => {
    expect(preview('a\r\nb\r\nc').querySelectorAll('br')).toHaveLength(2)
  })

  it('keeps breaks inside emphasis, lists and quotes', () => {
    expect(preview('**a\nb**').querySelectorAll('strong br')).toHaveLength(1)
    expect(preview('- a\n  b').querySelectorAll('li br')).toHaveLength(1)
    expect(preview('> a\n> b').querySelectorAll('blockquote br')).toHaveLength(1)
  })

  it('keeps an alert box an alert box', () => {
    const el = preview('> [!NOTE]\n> first\n> second')
    expect(el.querySelector('.markdown-alert-note')).not.toBeNull()
    expect(el.textContent).not.toContain('[!NOTE]')
    expect(el.querySelectorAll('.markdown-alert-note br')).toHaveLength(1)
  })
})

describe('angle brackets', () => {
  it('shows a type parameter and a placeholder as written', () => {
    const text = 'Use List<String> and <your-token>'
    expect(preview(text).textContent).toBe(text)
  })

  it.each(['<img src=x onerror=alert(1)>', '<script>alert(1)</script>'])(
    'shows %s as characters and builds no element',
    (html) => {
      const el = preview(`Payload: ${html} end`)
      expect(el.textContent).toBe(`Payload: ${html} end`)
      expect(el.querySelector('img, script')).toBeNull()

      const alone = preview(html)
      expect(alone.textContent).toBe(html)
      expect(alone.querySelector('img, script')).toBeNull()
    }
  )

  it('shows an HTML comment', () => {
    expect(preview('x <!-- y --> z').textContent).toBe('x <!-- y --> z')
  })

  it('shows a details block as its lines, not as a fold', () => {
    const el = preview('<details>\n<summary>More</summary>\nhidden\n</details>')
    expect(el.querySelector('details, summary')).toBeNull()
    expect(el.textContent).toContain('<summary>More</summary>')
    expect(el.querySelectorAll('br')).toHaveLength(3)
  })

  it('leaves code and tables as they are', () => {
    const el = preview('```\nList<String>\nb\n```\n\n| a | b |\n|---|---|\n| <x> | 2 |')
    expect(el.querySelector('pre code')?.textContent).toBe('List<String>\nb\n')
    expect(el.querySelector('td')?.textContent).toBe('<x>')
    expect(el.querySelectorAll('br')).toHaveLength(0)
  })

  it('keeps an uploaded image', () => {
    const el = preview('before\n![shot.png](/api/v1/attachments/abc-123)\nafter')
    expect(el.querySelector('img')?.getAttribute('src')).toBe('/api/v1/attachments/abc-123')
    expect(el.querySelectorAll('br')).toHaveLength(2)
  })
})

describe('definitions', () => {
  it('shows a link definition no link uses', () => {
    const el = preview('before\n\n[a]: https://example.com "note"\n\nafter')
    expect(paragraphs(el)).toEqual(['before', '[a]: https://example.com "note"', 'after'])
  })

  it('shows a footnote no text refers to', () => {
    const el = preview('before\n\n[^n]: a note\n\nafter')
    expect(paragraphs(el)).toEqual(['before', '[^n]: a note', 'after'])
  })

  it('shows the second definition of one name, which no link reads', () => {
    const el = preview('[x][a]\n\n[a]: https://example.com\n[a]: https://example.org')
    expect(paragraphs(el)).toEqual(['x', '[a]: https://example.org'])
  })

  it('uses a definition and does not show it again', () => {
    const el = preview('see [the page][a]\n\n[a]: https://example.com "note"')
    expect(el.querySelector('a')?.getAttribute('href')).toBe('https://example.com')
    expect(paragraphs(el)).toEqual(['see the page'])
    expect(el.textContent).not.toContain('[a]:')
  })

  it('uses a footnote and a definition only that footnote uses', () => {
    const el = preview('claim[^n]\n\n[^n]: see [here][a]\n\n[a]: https://example.com')
    expect(el.querySelector('.footnotes')?.textContent).toContain('see here')
    expect(el.textContent).not.toContain('[a]:')
    expect(el.textContent).not.toContain('[^n]')
  })
})

describe('an uploaded Markdown file', () => {
  it('reads as ordinary Markdown', () => {
    expect(preview('a\nb', true).querySelector('br')).toBeNull()
    expect(
      preview('<details><summary>s</summary>t</details>', true).querySelector('details')
    ).not.toBeNull()
    expect(preview('a\n\n[z]: https://example.com', true).textContent).toBe('a')
  })
})

describe("the editor's Preview tab", () => {
  it('shows what the saved text will show', async () => {
    const text = 'one\ntwo <three>\n\n[a]: https://example.com'
    const saved = preview(text).innerHTML
    const view = render(<MarkdownEditor value={text} onChange={() => {}} />)
    await userEvent.click(view.getByRole('tab', { name: 'Preview' }))
    expect(view.container.querySelector('.wmde-markdown')?.innerHTML).toBe(saved)
  })
})
