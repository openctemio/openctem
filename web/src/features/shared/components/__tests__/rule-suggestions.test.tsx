/**
 * The shared suggested-rules list: one plain line per suggestion, data
 * first as the API orders them, "Tighten: ..." for a rule that holds
 * something new, Use fills the form (it saves nothing), and nothing at all
 * when there is nothing to suggest or it is switched off.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'

const api = vi.hoisted(() => ({ get: vi.fn() }))
vi.mock('@/lib/api/client', () => ({ get: api.get }))

const { RuleSuggestions, ruleSuggestionsUrl } = await import('../rule-suggestions')

function wrap(node: React.ReactNode) {
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{node}</SWRConfig>
  )
}

const list = {
  kind: 'scan-approval',
  suggestions: [
    {
      id: 'data.tag.prod',
      source: 'data',
      tighten: true,
      text: 'scanApproval.tag',
      params: { tag: 'prod', count: '12' },
      rule: { name: 'x', conditions: { asset_tags: ['prod'] } },
    },
    {
      id: 'template.teamTag',
      source: 'template',
      tighten: false,
      text: 'groupScope.teamTagTemplate',
      params: { tag: 'payments' },
      rule: { rule_type: 'tag_match' },
    },
  ],
}

beforeEach(() => api.get.mockReset())

describe('RuleSuggestions', () => {
  it('lists each suggestion in plain words, data first, and Use fills the form', async () => {
    api.get.mockResolvedValue(list)
    const onUse = vi.fn()
    const user = userEvent.setup()
    wrap(<RuleSuggestions kind="scan-approval" onUse={onUse} />)

    const rows = await screen.findAllByTestId('rule-suggestion')
    expect(rows).toHaveLength(2)
    expect(rows[0]).toHaveTextContent(
      'Tighten: Active scans of the 12 assets tagged prod need one approval'
    )
    expect(rows[0]).toHaveTextContent('From your data')
    expect(rows[1]).toHaveTextContent('Assets tagged payments belong to this team')
    expect(rows[1]).not.toHaveTextContent('Tighten')
    expect(api.get).toHaveBeenCalledWith('/api/v1/rule-suggestions/scan-approval')

    await user.click(
      screen.getByRole('button', {
        name: 'Use: Tighten: Active scans of the 12 assets tagged prod need one approval',
      })
    )
    expect(onUse).toHaveBeenCalledWith(
      list.suggestions[0],
      'Active scans of the 12 assets tagged prod need one approval'
    )
    expect(screen.getByRole('button', { name: /tagged prod/ })).toHaveAttribute(
      'aria-pressed',
      'true'
    )
    expect(screen.getByText('In the form')).toBeInTheDocument()
  })

  it('shows nothing when there is nothing to suggest or the read fails', async () => {
    api.get.mockResolvedValueOnce({ kind: 'license-policy', suggestions: [] })
    const { container, unmount } = wrap(<RuleSuggestions kind="license-policy" onUse={vi.fn()} />)
    await waitFor(() => expect(api.get).toHaveBeenCalled())
    await waitFor(() => expect(container).toBeEmptyDOMElement())
    unmount()

    api.get.mockRejectedValueOnce(new Error('403'))
    const other = wrap(<RuleSuggestions kind="license-policy" onUse={vi.fn()} />)
    await waitFor(() => expect(other.container).toBeEmptyDOMElement())
  })

  it('reads nothing while switched off', () => {
    const { container } = wrap(
      <RuleSuggestions kind="group-scope" enabled={false} onUse={vi.fn()} />
    )
    expect(api.get).not.toHaveBeenCalled()
    expect(container).toBeEmptyDOMElement()
  })

  it('builds the route of the kind with its query', () => {
    expect(ruleSuggestionsUrl('group-scope', { group_id: 'g1', other: undefined })).toBe(
      '/api/v1/rule-suggestions/group-scope?group_id=g1'
    )
  })
})
