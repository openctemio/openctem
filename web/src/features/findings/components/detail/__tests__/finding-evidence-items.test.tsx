import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, fireEvent, render, screen } from '@testing-library/react'
import { FindingEvidenceItems } from '../finding-evidence-items'
import type { FindingEvidenceItem } from '../../../api/use-finding-evidence-items'

const mockReveal = vi.fn()
const mockCopy = vi.fn(async (_text: string) => true)
let canReveal = true

vi.mock('../../../api/use-finding-evidence-items', () => ({
  revealEvidence: (...args: unknown[]) => mockReveal(...args),
}))
vi.mock('@/lib/permissions', () => ({
  Permission: { EvidenceReveal: 'findings:evidence:reveal' },
  useHasPermission: (p: string) => p === 'findings:evidence:reveal' && canReveal,
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() } }))
vi.mock('@/lib/clipboard', () => ({ copyToClipboard: (t: string) => mockCopy(t) }))
vi.mock('@/features/shared/components/relative-time', () => ({
  RelativeTime: () => <span>just now</span>,
}))

const TOKEN = 'eyJhbGciOiJIUzI1NiJ9.real-token'
const PH = '«secret:authorization#1»'
const HOSTILE = '<img src=x onerror="window.__pwned=1"><script>window.__pwned=2</script>'

function record(overrides: Partial<FindingEvidenceItem> = {}): FindingEvidenceItem {
  const body = `${HOSTILE} version 7.1.0`
  const start = new TextEncoder().encode(`${HOSTILE} version `).length
  return {
    id: 'ev1',
    finding_id: 'f1',
    origin: 'detection',
    kind: 'http_exchange',
    tool_name: 'nuclei',
    rule_id: 'wordpress-click2shell',
    content_sha256: 'sha256:' + 'a'.repeat(64),
    size_bytes: 100,
    truncated: false,
    revealable: [PH],
    secrets_available: true,
    captured_at: new Date().toISOString(),
    created_at: new Date().toISOString(),
    curl: `curl -sS -i -H 'Authorization: Bearer ${PH}' 'https://h.example/wp-admin/js/theme.js'`,
    item: {
      kind: 'http_exchange',
      http: {
        request: {
          method: 'GET',
          url: 'https://h.example/wp-admin/js/theme.js',
          headers: [{ name: 'Authorization', value: `Bearer ${PH}` }],
        },
        response: { status: 200, reason: 'OK', body },
      },
      match: [{ location: 'response', part: 'body', start, end: start + 5 }],
    },
    ...overrides,
  }
}

describe('FindingEvidenceItems', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    canReveal = true
    ;(window as unknown as { __pwned?: number }).__pwned = undefined
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  it('lets a long unbroken value wrap inside the item instead of widening the drawer', () => {
    const long =
      '{"link":"https:\\/\\/h.example\\/wp-json\\/tribe\\/events\\/v1\\/organizers"}'.repeat(4)
    const rec = record()
    ;(rec.item as { extracted?: string[] }).extracted = [long]
    render(<FindingEvidenceItems findingId="f1" items={[rec]} />)
    const extracted = screen.getByText(/wp-json/).closest('p') as HTMLElement
    expect(extracted.className).toContain('[overflow-wrap:anywhere]')
    const item = screen.getByTestId('evidence-item')
    expect(item).toHaveClass('min-w-0')
    // Code blocks scroll inside their own box.
    expect(screen.getAllByTestId('evidence-text')[0]).toHaveClass('max-w-full', 'overflow-auto')
    // The footer (tool, rule, digests) wraps too.
    expect(screen.getByText(/Content sha256/).closest('p')?.className).toContain(
      '[overflow-wrap:anywhere]'
    )
  })

  it('renders hostile tool output as text, never as HTML', () => {
    const { container } = render(<FindingEvidenceItems findingId="f1" items={[record()]} />)
    expect(container.querySelector('img')).toBeNull()
    expect(container.querySelector('script')).toBeNull()
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined()
    expect(container.textContent).toContain('<script>window.__pwned=2</script>')
  })

  it('highlights the matched bytes', () => {
    render(<FindingEvidenceItems findingId="f1" items={[record()]} />)
    const marks = screen.getAllByTestId('evidence-match')
    expect(marks.map((m) => m.textContent)).toEqual(['7.1.0'])
  })

  it('shows masked values, and no Reveal without the permission', () => {
    canReveal = false
    const { container } = render(<FindingEvidenceItems findingId="f1" items={[record()]} />)
    expect(container.textContent).not.toContain(TOKEN)
    expect(screen.getAllByTestId('evidence-secret').length).toBeGreaterThan(0)
    expect(screen.queryByRole('button', { name: /reveal/i })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /with secrets/i })).not.toBeInTheDocument()
  })

  it('reveals on demand, then masks again after 60 seconds', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    mockReveal.mockResolvedValue({ [PH]: TOKEN })
    const { container } = render(<FindingEvidenceItems findingId="f1" items={[record()]} />)
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /reveal authorization #1/i }))
    })
    expect(mockReveal).toHaveBeenCalledWith('f1', 'ev1', [PH], 'view')
    expect(container.textContent).toContain(TOKEN)
    await act(async () => {
      vi.advanceTimersByTime(61_000)
    })
    expect(container.textContent).not.toContain(TOKEN)
  })

  it('does not offer reveal once the secrets expired', () => {
    render(
      <FindingEvidenceItems
        findingId="f1"
        items={[record({ secrets_available: false, revealable: [] })]}
      />
    )
    expect(screen.queryByRole('button', { name: /reveal/i })).not.toBeInTheDocument()
  })

  it('says beside a value that was not kept why nobody can reveal it', () => {
    const rec = record({
      kind: 'raw_text',
      curl: undefined,
      item: { kind: 'raw_text', text: 'password=«secret:redacted#0» ok' },
    })
    render(<FindingEvidenceItems findingId="f1" items={[rec]} />)
    const chip = screen.getByTestId('evidence-secret-hidden')
    expect(chip).toHaveTextContent('Hidden, not saved for Reveal')
    expect(chip).toHaveAttribute('title', expect.stringContaining('nobody can show it'))
    expect(screen.queryByRole('button', { name: /^reveal/i })).not.toBeInTheDocument()
  })

  it('copies curl masked by default, and with secrets only through a reveal', async () => {
    mockReveal.mockResolvedValue({ [PH]: "tok'en" })
    render(<FindingEvidenceItems findingId="f1" items={[record()]} />)
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /copy curl/i }))
    })
    expect(mockCopy).toHaveBeenLastCalledWith(expect.stringContaining(PH))
    expect(mockReveal).not.toHaveBeenCalled()

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /with secrets/i }))
    })
    expect(mockReveal).toHaveBeenCalledWith('f1', 'ev1', [PH], 'copy_curl')
    expect(mockCopy).toHaveBeenLastCalledWith(
      "curl -sS -i -H 'Authorization: Bearer tok'\\''en' 'https://h.example/wp-admin/js/theme.js'"
    )
  })

  it('shows an unknown kind as text', () => {
    const { container } = render(
      <FindingEvidenceItems
        findingId="f1"
        items={[
          record({
            kind: 'grpc_call',
            curl: undefined,
            revealable: [],
            item: { kind: 'grpc_call', text: '{\n  "service": "a.B"\n}' },
          }),
        ]}
      />
    )
    expect(container.textContent).toContain('grpc_call')
    expect(screen.getByTestId('evidence-text').textContent).toContain('"service": "a.B"')
  })

  it('folds the tool curl item into the HTTP exchange of the same capture', () => {
    const at = '2026-10-20T10:00:00Z'
    const exchange = record({ created_at: at })
    const curl = record({
      id: 'ev2',
      kind: 'curl',
      curl: undefined,
      created_at: at,
      item: { kind: 'curl', text: "curl -X 'GET' 'https://h.example/'" },
    })
    // Stored last, the curl item comes first from the API.
    render(<FindingEvidenceItems findingId="f1" items={[curl, exchange]} />)
    expect(screen.getAllByTestId('evidence-item')).toHaveLength(1)
    expect(screen.getByText('Response')).toBeInTheDocument()
    expect(screen.getByText(/200/)).toBeInTheDocument()
  })

  it('keeps a curl item that has no HTTP exchange beside it', () => {
    render(
      <FindingEvidenceItems
        findingId="f1"
        items={[
          record({
            kind: 'curl',
            curl: undefined,
            revealable: [],
            item: { kind: 'curl', text: "curl 'https://h.example/'" },
          }),
        ]}
      />
    )
    expect(screen.getAllByTestId('evidence-item')).toHaveLength(1)
  })

  it('folds headers away in the compact layout, keeping a matched header open', () => {
    const { rerender } = render(<FindingEvidenceItems findingId="f1" items={[record()]} compact />)
    const headers = screen.getAllByTestId('evidence-headers')
    expect(headers[0]).not.toHaveAttribute('open')
    const matched = record({
      item: {
        kind: 'http_exchange',
        match: [{ location: 'response', part: 'header' }],
        http: {
          request: { method: 'GET', url: 'https://h.example/' },
          response: { status: 200, headers: [{ name: 'Server', value: 'x' }] },
        },
      },
    })
    rerender(<FindingEvidenceItems findingId="f1" items={[matched]} compact />)
    const after = screen.getAllByTestId('evidence-headers')
    expect(after[after.length - 1]).toHaveAttribute('open')
  })
})

describe('FindingEvidenceItems, a screenshot a tool reported', () => {
  // The reference is whatever the tool sent: it is never followed.
  it.each(['https://images.example.com/shot.png', '/api/v1/attachments/a1'])(
    'makes no link and no picture of its reference %s',
    (ref) => {
      const rec = record({
        kind: 'screenshot',
        curl: undefined,
        revealable: [],
        item: { kind: 'screenshot', artifact: { media_type: 'image/png', ref } },
      } as unknown as Partial<FindingEvidenceItem>)
      const { container } = render(<FindingEvidenceItems findingId="f1" items={[rec]} />)
      expect(screen.getByText(/image\/png/)).toBeInTheDocument()
      expect(container.querySelector('img, [src], a[href]')).toBeNull()
    }
  )
})
