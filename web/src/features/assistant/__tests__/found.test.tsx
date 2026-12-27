import { beforeEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'

// The filter behind an answer (server/docs/specs/in-product-assistant.md, R36,
// scenarios 55 to 59).

const get = vi.fn()
const csrfFetch = vi.fn()
vi.mock('@/lib/api/client', async (original) => ({
  ...(await original<typeof import('@/lib/api/client')>()),
  get: (...a: unknown[]) => get(...a),
  csrfFetch: (...a: unknown[]) => csrfFetch(...a),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 'org-1' } }),
}))

import { SWRConfig } from 'swr'
import { Answer } from '../components/answer'
import type { AssistantCitation, AssistantMessage, AssistantStep } from '../types'

const ASSET = '01a12aa1-8071-74f1-999a-9de298f5b700'
const HA = '01a12aa1-8071-74f1-999a-9de298f5b701'

const row = (n: number) => ({
  id: `01a12aa1-8071-74f1-999a-9de298f5b78${n}`,
  title: `From the list ${n}`,
  message: `From the list ${n}`,
  source: 'dast',
  severity: 'high',
  asset: { id: ASSET, name: 'web-01', type: 'host' },
  assigned_to: HA,
  assigned_to_user: { id: HA, name: 'Ha Tran', email: 'ha@example.com' },
})

let list: (q: URLSearchParams) => unknown = () => ({ data: [row(1), row(2)], total: 40 })
const asked = () =>
  get.mock.calls
    .map(([url]) => String(url))
    .filter((url) => url.startsWith('/api/v1/findings?'))
    .map((url) => new URLSearchParams(url.split('?')[1]))

beforeEach(() => {
  get.mockReset()
  csrfFetch.mockReset()
  list = () => ({ data: [row(1), row(2)], total: 40 })
  get.mockImplementation(async (url: string) => {
    if (url.startsWith('/api/v1/findings/quick-views'))
      return { views: [], include_informational: false }
    if (url.startsWith('/api/v1/findings?')) return list(new URLSearchParams(url.split('?')[1]))
    if (url.startsWith('/api/v1/meta/filters/findings'))
      return {
        contract: {
          fields: [
            { name: 'assigned_to', type: 'id', ops: ['in', 'not_in', 'is_null'] },
            { name: 'epss_score', type: 'number', ops: ['gte', 'lte'] },
          ],
        },
      }
    if (url === `/api/v1/assets/${ASSET}`) throw Object.assign(new Error('x'), { statusCode: 404 })
    throw new Error(`unexpected ${url}`)
  })
})

const cited: AssistantCitation = {
  type: 'finding',
  id: '01a12aa1-8071-74f1-999a-9de298f5b799',
  label: 'From the answer',
  href: '/findings/01a12aa1-8071-74f1-999a-9de298f5b799',
  row: true,
}

function show(query: string, step: Partial<AssistantStep> = {}, over = {}) {
  const message: AssistantMessage = {
    id: 'm1',
    role: 'assistant',
    content: 'Twelve match.',
    citations: [cited],
    steps: [{ tool: 'list_findings', read: 12, total: 12, list: `/findings?${query}`, ...step }],
    status: 'complete',
    unchecked_numbers: false,
    part_of_data: false,
    left_out: false,
    hidden: false,
    ai: true,
    created_at: '2026-12-27T00:00:00Z',
    ...over,
  }
  render(
    <SWRConfig value={{ provider: () => new Map(), errorRetryCount: 0 }}>
      <Answer message={message} onAsk={vi.fn()} />
    </SWRConfig>
  )
  return screen.getByTestId('assistant-answer')
}

const chips = () => screen.queryByTestId('assistant-filter')?.textContent ?? ''
const remove = (name: RegExp) => fireEvent.click(screen.getByRole('button', { name }))
const link = () => screen.getByRole('link', { name: /in the list|Open the list/ })

describe('the filter behind an answer', () => {
  it('shows each condition in the words of the findings page, and asks nothing', () => {
    show('informational=false&practice_not=compliance&severity=critical%2Chigh&state=open&q=log4j')
    expect(chips()).toContain('Severity: Critical, High')
    expect(chips()).toContain('State: Open')
    expect(chips()).toContain('Search: log4j')
    // What the page leaves out by itself is no condition of the question.
    expect(chips()).not.toMatch(/compliance|informational|practice/i)
    expect(link()).toHaveTextContent('Open all 12 findings in the list')
    expect(get).not.toHaveBeenCalled()
  })

  it('has none without a list the page can show', () => {
    show('', { list: undefined })
    expect(screen.queryByTestId('assistant-filter')).toBeNull()
    expect(screen.getByTestId('assistant-rows')).toHaveTextContent('From the answer')
  })

  it('asks the list, not the model, when a condition is taken away', async () => {
    show('practice_not=compliance&severity=critical&state=open')
    remove(/Remove filter Severity: Critical/)
    await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('40 findings now'))
    expect(csrfFetch).not.toHaveBeenCalled()
    const q = asked().at(-1)!
    // What the page would ask, its defaults included.
    expect(Object.fromEntries(q)).toEqual({
      state: 'open',
      practice_not: 'compliance',
      informational: 'false',
      status_not: 'draft,in_review',
      page: '1',
      per_page: '5',
    })
    expect(chips()).toBe('State: Open')
    expect(link()).toHaveTextContent('Open all 40 findings in the list')
    expect(link()).toHaveAttribute('href', '/findings?practice_not=compliance&state=open')
    const rows = screen.getByTestId('assistant-rows')
    expect(rows).toHaveTextContent('From the list 1')
    expect(rows).not.toHaveTextContent('From the answer')
    // The button that was pressed is gone.
    expect(screen.getByRole('button', { name: 'Put back' })).toHaveFocus()

    fireEvent.click(screen.getByRole('button', { name: 'Put back' }))
    expect(chips()).toContain('Severity: Critical')
    // That button is gone too: the next Tab starts at the filter.
    expect(screen.getByTestId('assistant-found')).toHaveFocus()
    expect(screen.getByTestId('assistant-rows')).toHaveTextContent('From the answer')
    expect(link()).toHaveTextContent('Open all 12 findings in the list')
  })

  it('takes the state away as "all", which the page reads the same way', async () => {
    show('practice_not=compliance&severity=critical&state=open')
    remove(/Remove filter State: Open/)
    await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('40 findings now'))
    expect(link()).toHaveAttribute(
      'href',
      '/findings?practice_not=compliance&severity=critical&state=all'
    )
    expect(asked().at(-1)!.get('state')).toBe('all')
  })

  it('widens an answer that found nothing', async () => {
    show(
      'severity=critical&state=open&practice_not=compliance',
      {
        empty: true,
        total: 0,
        read: 0,
      },
      { citations: [] }
    )
    expect(link()).toHaveTextContent('Open the list')
    remove(/Remove filter Severity: Critical/)
    await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('40 findings now'))
  })

  it('shows no number and no record when the list is refused, and keeps the way back', async () => {
    list = () => {
      throw Object.assign(new Error('no'), { statusCode: 403 })
    }
    show('severity=critical&state=open')
    await act(async () => remove(/Remove filter Severity: Critical/))
    await waitFor(() =>
      expect(screen.getByRole('status')).toHaveTextContent('The list could not be read.')
    )
    expect(screen.queryByTestId('assistant-rows')).toBeNull()
    expect(screen.queryByText(/findings now/)).toBeNull()
    expect(link()).toHaveTextContent('Open the list')
    list = () => ({ data: [row(1)], total: 1 })
    fireEvent.click(screen.getByRole('button', { name: 'Try again' }))
    await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('1 finding now'))
    expect(screen.getByRole('button', { name: 'Put back' })).toBeVisible()
  })

  it('says nothing about an asset the person may not open', async () => {
    show(`asset_id=${ASSET}&state=open`)
    await waitFor(() => expect(chips()).toContain('Unknown asset'))
    expect(chips()).not.toContain(ASSET)
  })

  it('names the person findings are given to, and a condition only the API knows', async () => {
    show(`assigned_to=${HA}&epss_score_gte=0.5&state=open`)
    await waitFor(() => expect(chips()).toContain('Ha Tran'))
    expect(chips()).toContain('0.5')
    expect(within(screen.getByTestId('assistant-filter')).queryByText(new RegExp(HA))).toBeNull()
    // The records stay those of the answer.
    expect(screen.getByTestId('assistant-rows')).toHaveTextContent('From the answer')
  })

  it('draws a hostile value as text', () => {
    show(`q=${encodeURIComponent('<img src=x onerror=alert(1)>\u202Egnp.exe')}&state=open`)
    const filter = screen.getByTestId('assistant-filter')
    expect(filter.querySelector('img')).toBeNull()
    expect(filter.textContent).toContain('<img src=x')
    expect(filter.textContent).not.toContain('\u202E')
  })
})
