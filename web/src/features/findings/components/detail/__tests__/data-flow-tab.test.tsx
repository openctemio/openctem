import { describe, it, expect, vi } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import type { FindingDetail } from '../../../types'
import type { ApiDataFlow } from '../../../api/finding-api.types'
import { mapDataFlow } from '../../../lib/finding-detail'

vi.mock('@/lib/clipboard', () => ({ copyToClipboard: vi.fn(async () => true) }))

const { DataFlowTab } = await import('../data-flow-tab')

function finding(over: Partial<FindingDetail> = {}): FindingDetail {
  return {
    id: 'f1',
    title: 'SQL injection',
    description: '',
    severity: 'high',
    status: 'new',
    source: 'sast',
    assets: [],
    evidence: [],
    remediation: { description: '', steps: [], references: [], progress: 0 },
    relatedFindings: [],
    discoveredAt: '2026-10-01T00:00:00Z',
    createdAt: '2026-10-01T00:00:00Z',
    updatedAt: '2026-10-01T00:00:00Z',
    activities: [],
    ...over,
  } as FindingDetail
}

// The API's ordered trace: source, sanitizer, sink (the sanitizer between).
const apiFlow: ApiDataFlow = {
  sources: [{ path: 'src/routes.js', line: 9, snippet: 'const id = req.query.id', index: 0 }],
  sanitizers: [{ path: 'src/db.js', line: 21, snippet: 'escape(id)', index: 1 }],
  sinks: [{ path: 'src/db.js', line: 22, snippet: 'db.query(q)', index: 2 }],
  traces: [
    {
      index: 0,
      commit_sha: '0123456789abcdef0123456789abcdef01234567',
      steps: [
        {
          index: 2,
          location_type: 'sink',
          location: { path: 'src/db.js', line: 22, snippet: 'db.query(q)' },
        },
        {
          index: 0,
          location_type: 'source',
          label: 'req.query.id',
          location: {
            path: 'src/routes.js',
            line: 9,
            snippet: 'const id = req.query.id',
            function_name: 'getOrder',
          },
        },
        {
          index: 1,
          location_type: 'sanitizer',
          location: { path: 'src/db.js', line: 21, snippet: 'escape(id)' },
        },
      ],
    },
  ],
}

describe('mapDataFlow', () => {
  it('keeps the trace in step order, with the sanitizer and the snippet', () => {
    const df = mapDataFlow(apiFlow)
    expect(df?.steps.map((s) => s.type)).toEqual(['source', 'sanitizer', 'sink'])
    expect(df?.steps[0]).toMatchObject({
      content: 'const id = req.query.id',
      label: 'req.query.id',
      functionName: 'getOrder',
    })
  })

  it('falls back to the grouped locations ordered by index', () => {
    const { traces: _traces, ...grouped } = apiFlow
    expect(mapDataFlow(grouped)?.steps.map((s) => s.type)).toEqual(['source', 'sanitizer', 'sink'])
  })

  it('is undefined without a step', () => {
    expect(mapDataFlow(undefined)).toBeUndefined()
    expect(mapDataFlow({ traces: [{ index: 0, steps: [] }] })).toBeUndefined()
  })
})

describe('DataFlowTab', () => {
  it('says the scanner reported no data flow', () => {
    render(<DataFlowTab finding={finding()} />)
    expect(screen.getByText('This scanner did not report a data flow')).toBeInTheDocument()
  })

  it('renders source, sanitizer and sink in order with file:line and code', () => {
    render(<DataFlowTab finding={finding({ dataFlow: mapDataFlow(apiFlow) })} />)
    const badges = screen.getAllByText(/^Step \d: /).map((b) => b.textContent)
    expect(badges).toEqual(['Step 1: Source', 'Step 2: Sanitizer', 'Step 3: Sink'])
    expect(screen.getByText('src/routes.js')).toBeInTheDocument()
    expect(screen.getAllByText(':22').length).toBeGreaterThan(0)
    expect(screen.getByText('getOrder')).toBeInTheDocument()
    // No repository URL: no link.
    expect(screen.queryByText('View this line at the scanned commit')).not.toBeInTheDocument()
  })

  it('links each step to its file at the scanned commit', () => {
    render(
      <DataFlowTab
        finding={finding({
          dataFlow: mapDataFlow(apiFlow),
          repositoryUrl: 'https://github.com/acme/shop',
          // The finding's latest commit is not the trace's: the trace's wins.
          commitSha: 'ffffffffffffffffffffffffffffffffffffffff',
        })}
      />
    )
    const links = screen.getAllByRole('link', { name: /View this line at the scanned commit/ })
    expect(links).toHaveLength(3)
    expect(links[0]).toHaveAttribute(
      'href',
      'https://github.com/acme/shop/blob/0123456789abcdef0123456789abcdef01234567/src/routes.js#L9'
    )
    expect(links[0]).toHaveAttribute('rel', expect.stringContaining('noopener'))
  })

  it('does not link without the commit the trace was reported for', () => {
    const { traces, ...rest } = apiFlow
    const withoutCommit = { ...rest, traces: traces?.map(({ commit_sha: _c, ...tr }) => tr) }
    render(
      <DataFlowTab
        finding={finding({
          dataFlow: mapDataFlow(withoutCommit),
          repositoryUrl: 'https://github.com/acme/shop',
          commitSha: 'ffffffffffffffffffffffffffffffffffffffff',
        })}
      />
    )
    expect(screen.queryAllByRole('link')).toHaveLength(0)
  })

  it('never links a repository URL with an unsafe scheme', () => {
    render(
      <DataFlowTab
        finding={finding({
          dataFlow: mapDataFlow(apiFlow),
          repositoryUrl: 'javascript:alert(1)',
        })}
      />
    )
    expect(screen.queryAllByRole('link')).toHaveLength(0)
    expect(document.body.innerHTML).not.toContain('javascript:')
  })
})

const ctx = (from: number, to: number) =>
  Array.from({ length: to - from + 1 }, (_, i) => `row ${from + i} code`).join('\n')

const ctxFlow: ApiDataFlow = {
  traces: [
    {
      index: 0,
      steps: [
        {
          index: 0,
          location_type: 'source',
          location: {
            path: 'src/a.js',
            line: 19,
            column: 5,
            end_column: 8,
            snippet: 'row',
            context_snippet: ctx(14, 24),
            context_start_line: 14,
          },
        },
        {
          index: 1,
          location_type: 'intermediate',
          location: {
            path: 'src/a.js',
            line: 20,
            snippet: 'code',
            context_snippet: ctx(15, 25),
            context_start_line: 15,
          },
        },
        {
          index: 2,
          location_type: 'sink',
          location: {
            path: 'src/a.js',
            line: 22,
            snippet: 'db.query',
            label: 'code',
            context_snippet: ctx(17, 27),
            context_start_line: 17,
          },
        },
        {
          index: 3,
          location_type: 'sink',
          location: {
            path: 'src/b.js',
            line: 3,
            snippet: 'x',
            context_snippet: ctx(1, 8),
            context_start_line: 1,
          },
        },
        {
          index: 4,
          location_type: 'sink',
          location: { path: 'src/c.js', line: 7, snippet: 'plain' },
        },
      ],
    },
  ],
}

describe('DataFlowTab code context', () => {
  it('merges nearby steps of one file into one block with a marker per step', () => {
    render(<DataFlowTab finding={finding({ cwe: 'CWE-89', dataFlow: mapDataFlow(ctxFlow) })} />)
    const blocks = screen.getAllByTestId('data-flow-block')
    // a.js (steps 1-3), b.js (step 4); c.js has no context and keeps the plain card.
    expect(blocks).toHaveLength(2)
    const first = within(blocks[0])
    expect(first.getAllByTestId('code-context-marker').map((m) => m.textContent)).toEqual([
      '1',
      '2',
      '3',
    ])
    expect(first.getAllByTestId('code-context')).toHaveLength(1)
    // union of windows 14..27
    expect(blocks[0].querySelectorAll('[data-line]')).toHaveLength(14)
    expect(within(blocks[1]).getAllByTestId('code-context-marker')).toHaveLength(1)
  })

  it('writes a plain-words caption per step, with the sink target from the CWE', () => {
    render(<DataFlowTab finding={finding({ cwe: 'CWE-89', dataFlow: mapDataFlow(ctxFlow) })} />)
    const captions = screen.getAllByTestId('data-flow-caption').map((c) => c.textContent)
    expect(captions[0]).toBe('Source: untrusted input row enters here')
    expect(captions[1]).toBe('Propagation: the value flows into code')
    expect(captions[2]).toBe('Sink: db.query reaches the database query here')
  })

  it('marks the token by its column range', () => {
    render(<DataFlowTab finding={finding({ dataFlow: mapDataFlow(ctxFlow) })} />)
    // line 19 is 'row 19 code', columns 5..8 (end exclusive) = '19 '? columns are 1-based: chars 4..6
    expect(screen.getAllByTestId('code-context-token')[0].textContent).toBe('19 ')
  })

  it('falls back to the single-step card for a step without context', () => {
    render(<DataFlowTab finding={finding({ dataFlow: mapDataFlow(ctxFlow) })} />)
    expect(screen.getByText('src/c.js')).toBeInTheDocument()
    expect(screen.getAllByTestId('data-flow-block')).toHaveLength(2)
  })
})
