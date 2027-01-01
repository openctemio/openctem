import { render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

let knowledge: unknown[] | undefined
vi.mock('../../api/use-ai-agents', () => ({
  useAIRunSources: () => ({ data: { knowledge } }),
}))
const { RunSources } = await import('../run-sources')

const source = (version_digest: string, over = {}) => ({
  version_digest,
  document_title: `Text ${version_digest}`,
  restricted: false,
  deleted: false,
  ...over,
})
const hidden = { restricted: true, document_title: undefined }

describe('the knowledge an AI answer used', () => {
  it('names what the reader may open and counts what they may not', () => {
    // Two excerpts of one hidden text are one source.
    knowledge = [
      source('a'),
      source('b', hidden),
      source('b', hidden),
      source('c', { deleted: true }),
    ]
    render(<RunSources runId="r" />)
    expect(
      screen.getByText('Text a, 1 source you cannot open, 1 deleted source')
    ).toBeInTheDocument()
  })

  it('only hidden ones: says so instead of nothing', () => {
    knowledge = [source('b', hidden)]
    render(<RunSources runId="r" />)
    expect(screen.getByText('1 source you cannot open')).toBeInTheDocument()
  })

  it('none used: nothing', () => {
    knowledge = undefined
    const { container } = render(<RunSources runId="r" />)
    expect(container).toBeEmptyDOMElement()
  })
})
