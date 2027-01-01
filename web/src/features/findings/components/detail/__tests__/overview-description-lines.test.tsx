/**
 * A scanner hard-wraps its text, so its line ends are not the author's; the
 * lines of a description a person or an AI wrote are.
 */
import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import type { FindingDetail } from '../../../types'

// next/dynamic loads the renderer later; the test renders the real one at once.
vi.mock('next/dynamic', async () => {
  const { default: MDEditor } = await import('@uiw/react-md-editor')
  return { default: () => MDEditor.Markdown }
})

vi.mock('@/features/ai-triage/api', () => ({ useTriageResult: () => ({ data: null }) }))
vi.mock('@/lib/clipboard', () => ({ copyToClipboard: vi.fn(async () => true) }))
// The identity section has its own test; here it reads nothing.
vi.mock('../../../api/use-finding-issue-group', () => ({
  useFindingIssueGroup: () => ({ members: [], mutate: vi.fn() }),
  unlinkIssue: vi.fn(),
}))
vi.mock('../../../api/use-finding-identity', () => ({
  useFindingIdentity: () => ({
    identity: null,
    isLoading: false,
    error: undefined,
    mutate: vi.fn(),
  }),
}))
vi.mock('../../../api/use-finding-groups', () => ({
  useRelatedCVEs: (cve: string | null) => ({
    data: cve
      ? {
          source_cve: cve,
          related_cves: [
            { cve_id: 'CVE-2014-0346', title: 'x', severity: 'high', finding_count: 2 },
            { cve_id: 'CVE-2016-2107', title: 'y', severity: 'high', finding_count: 1 },
          ],
        }
      : undefined,
  }),
}))

const { OverviewTab } = await import('../overview-tab')

// Hard-wrapped, as scanners send their advisory text.
const WRAPPED = 'The remote service accepts a weak cipher, which an\nattacker could use.'

function show(source: string) {
  const finding = {
    id: 'f1',
    title: 'Weak cipher',
    description: WRAPPED,
    severity: 'high',
    status: 'new',
    source,
    assets: [],
    evidence: [],
    remediation: { description: '', steps: [], references: [], progress: 0 },
    relatedFindings: [],
    activities: [],
  } as unknown as FindingDetail
  return render(<OverviewTab finding={finding} />)
}

describe('Finding overview: a hard-wrapped description', () => {
  it("flows a scanner's description as one paragraph", () => {
    show('va')
    const p = screen.getByText(/weak cipher, which/)
    expect(p.textContent).toBe(WRAPPED)
    expect(p).not.toHaveClass('whitespace-pre-line')
    expect(p.querySelector('br')).toBeNull()
  })

  it.each(['pentest', 'manual'])('keeps the lines of a %s description', (source) => {
    const { container } = show(source)
    expect(container.querySelectorAll('.wmde-markdown br')).toHaveLength(1)
  })
})
