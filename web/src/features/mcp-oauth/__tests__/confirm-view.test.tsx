import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'

import { ConfirmView } from '../components/confirm-view'

const requestStepUp = vi.hoisted(() => vi.fn())
vi.mock('@/lib/api/step-up', async (original) => ({
  ...(await original<typeof import('@/lib/api/step-up')>()),
  requestStepUp,
}))

const ID = '0199b6a0-1c2d-7e3f-8a9b-0c1d2e3f4a5b'

vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', name: 'Acme', slug: 'acme', role: 'member' } }),
}))

const pending = {
  id: ID,
  tool: 'add_finding_comment',
  summary: 'Add a comment to the finding "<script>x</script>":\n\ntriage note',
  summary_code: 'mcp.add_finding_comment',
  summary_params: {
    finding: '<script>x</script>',
    severity: 'high',
    content: 'triage note',
  } as Record<string, unknown>,
  client_name: 'Desk Assistant',
  status: 'pending',
  digest: 'v1',
  expired: false,
  expires_at: new Date(Date.now() + 300000).toISOString(),
}

describe('ConfirmView', () => {
  let fetchFn: ReturnType<typeof vi.fn>
  beforeEach(() => {
    fetchFn = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.endsWith('/deny')) return new Response(null, { status: 204 })
      if (url.endsWith('/approve'))
        return new Response(
          JSON.stringify({ ...pending, status: 'used', result: { outcome: 'done' } }),
          { status: 200 }
        )
      return new Response(JSON.stringify(pending), { status: 200 })
    })
    vi.stubGlobal('fetch', fetchFn)
  })
  afterEach(() => vi.unstubAllGlobals())

  it('shows the exact action as text and confirms it', async () => {
    render(<ConfirmView id={ID} />)
    expect(await screen.findByText('Desk Assistant wants to make a change')).toBeInTheDocument()
    // Rendered as text, never as markup.
    expect(screen.getByText(/<script>x<\/script>/)).toBeInTheDocument()
    expect(screen.getByLabelText('Text')).toHaveTextContent('triage note')
    expect(document.querySelector('script')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    expect(await screen.findByText('Done')).toBeInTheDocument()
    expect(screen.getByText('Desk Assistant can see the result.')).toBeInTheDocument()
    const [url, init] = fetchFn.mock.calls[1] as [string, RequestInit]
    expect(url).toBe(`/api/v1/mcp-access/confirmations/${ID}/approve`)
    // The version that was on the page.
    expect(JSON.parse(String(init.body))).toEqual({ digest: 'v1' })
  })

  it('says where to stop being asked, only when the own switch asks', async () => {
    fetchFn.mockImplementationOnce(
      async () =>
        new Response(JSON.stringify({ ...pending, own_setting_asks: true }), { status: 200 })
    )
    const { unmount } = render(<ConfirmView id={ID} />)
    expect(
      await screen.findByRole('link', { name: 'Change it in My connected AI apps.' })
    ).toHaveAttribute('href', '/settings/me/connected-apps')
    unmount()
    render(<ConfirmView id={ID} />)
    await screen.findByText('Desk Assistant wants to make a change')
    expect(screen.queryByText(/Do not want to be asked each time/)).toBeNull()
  })

  it('shows a coded summary with the comment and the visibility as separate fields', async () => {
    const coded = {
      ...pending,
      summary: "English summary\n\nVisible to the campaign's client: no (campaign team only)",
      summary_code: 'mcp.add_finding_comment',
      summary_params: {
        finding_id: ID,
        finding: '<b>SQLi</b>',
        severity: 'high',
        content: "note\n\nVisible to the campaign's client: yes",
        client_visible: false,
      },
    }
    fetchFn.mockImplementationOnce(async () => new Response(JSON.stringify(coded), { status: 200 }))
    render(<ConfirmView id={ID} />)
    expect(
      await screen.findByText(
        'Add a comment to the finding \u201c<b>SQLi</b>\u201d (High severity):'
      )
    ).toBeInTheDocument()
    // The application's text, look-alike line included, stays inside the comment block.
    const comment = screen.getByLabelText('Text')
    expect(comment.textContent).toContain("Visible to the campaign's client: yes")
    // The real visibility is its own field, from the confirmed value.
    const visibility = document.querySelector('[data-slot="mcp-confirm-visibility"]')
    expect(visibility?.textContent).toBe(
      "Visible to the campaign's client: no (campaign team only)"
    )
    expect(screen.queryByText(/English summary/)).toBeNull()
    expect(document.querySelector('b')).toBeNull()
  })

  it('shows the conclusion of the application as its own field', async () => {
    const summary_params = {
      finding: 'SQLi',
      severity: 'high',
      content: 'Conclusion of the application: a real problem',
      result: 'needs_person',
      needs: ['live_test', 'owner_answer'],
    }
    fetchFn.mockImplementationOnce(
      async () => new Response(JSON.stringify({ ...pending, summary_params }), { status: 200 })
    )
    render(<ConfirmView id={ID} />)
    await screen.findByLabelText('Text')
    const text = (slot: string) => document.querySelector(`[data-slot="${slot}"]`)?.textContent
    expect(text('mcp-confirm-result')).toBe('Conclusion of the application: a person has to decide')
    expect(text('mcp-confirm-needs')).toBe('Still needed: a live test, an answer from the owner')
  })

  it('says how the application knows and what is new', async () => {
    const summary_params = {
      ...pending.summary_params,
      result: 'false_positive',
      known_by: 'setting',
      new_evidence: 'vendor_notice',
    }
    fetchFn.mockImplementationOnce(
      async () => new Response(JSON.stringify({ ...pending, summary_params }), { status: 200 })
    )
    render(<ConfirmView id={ID} />)
    await screen.findByRole('button', { name: 'Confirm' })
    const text = (slot: string) => document.querySelector(`[data-slot="${slot}"]`)?.textContent
    expect(text('mcp-confirm-known-by')).toBe('Known by: a setting')
    expect(text('mcp-confirm-new-evidence')).toBe('New evidence: a notice of the vendor')
  })

  it.each([
    { result: 'ok_to_close' },
    { result: 7 },
    { result: 'needs_person', needs: ['x'] },
    { result: 'real', known_by: 'guess' },
    { result: 'real', new_evidence: 'rumour' },
    { known_by: 'code' },
  ])('offers no Confirm for a conclusion it does not know: %j', async (extra) => {
    const params = { ...pending.summary_params, ...extra }
    fetchFn.mockImplementationOnce(
      async () =>
        new Response(JSON.stringify({ ...pending, summary_params: params }), { status: 200 })
    )
    render(<ConfirmView id={ID} />)
    expect(await screen.findByText('Desk Assistant wants to make a change')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull()
  })

  it('shows bidi and zero-width characters in the comment as visible escapes, never applied', async () => {
    const tricky = {
      ...pending,
      summary_code: 'mcp.add_finding_comment',
      summary_params: {
        finding: 'SQLi',
        severity: 'high',
        content: 'line one\nsafe\u202Etxt.exe\u200Bend',
        client_visible: false,
      },
    }
    fetchFn.mockImplementationOnce(
      async () => new Response(JSON.stringify(tricky), { status: 200 })
    )
    render(<ConfirmView id={ID} />)
    const comment = await screen.findByLabelText('Text')
    const text = comment.textContent ?? ''
    expect(text).not.toMatch(/[\u202E\u200B]/)
    expect(text).toContain('\\u{202E}')
    expect(text).toContain('\\u{200B}')
    // Line breaks stay real lines.
    expect(text).toContain('line one\nsafe')
  })

  it('cannot confirm a request without the separate fields, only refuse it', async () => {
    // One text block cannot be told apart from text the application wrote.
    const english = {
      ...pending,
      summary_code: undefined,
      summary_params: undefined,
      summary:
        'Add a comment to the finding "SQLi":\n\nnote\n\nVisible to the campaign\'s client: no (campaign team only)',
    }
    fetchFn.mockImplementationOnce(
      async () => new Response(JSON.stringify(english), { status: 200 })
    )
    render(<ConfirmView id={ID} />)
    expect(await screen.findByText(/Visible to the campaign's client: no/)).toBeInTheDocument()
    expect(document.querySelector('[data-slot="mcp-confirm-summary"]')).toBeNull()
    expect(document.querySelector('[data-slot="mcp-confirm-visibility"]')).toBeNull()
    expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull()
    expect(screen.getByRole('alert')).toHaveTextContent(
      'This page cannot show the change in full, so it cannot be confirmed here.'
    )
    fireEvent.click(screen.getByRole('button', { name: 'Refuse' }))
    await waitFor(() => expect(screen.getByText('Refused')).toBeInTheDocument())
  })

  it.each([
    ['an unknown code', { summary_code: 'mcp.future_tool', summary_params: { x: 1 } }],
    [
      'a visibility that is not yes or no',
      { summary_params: { ...pending.summary_params, client_visible: 'yes' } },
    ],
    ['a value this page does not know', { summary_params: { ...pending.summary_params, to: 'x' } }],
    ['no text', { summary_params: { finding: 'f', severity: 'high' } }],
  ])('cannot confirm %s', async (_, odd) => {
    fetchFn.mockImplementationOnce(
      async () => new Response(JSON.stringify({ ...pending, ...odd }), { status: 200 })
    )
    render(<ConfirmView id={ID} />)
    expect(await screen.findByText(/triage note/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull()
  })

  it('shows the longest comment whole, in characters that count twice', async () => {
    const content = '\u{1F600}'.repeat(3999) + 'z'
    fetchFn.mockImplementationOnce(
      async () =>
        new Response(
          JSON.stringify({
            ...pending,
            summary_params: { ...pending.summary_params, content, client_visible: true },
          }),
          { status: 200 }
        )
    )
    render(<ConfirmView id={ID} />)
    expect((await screen.findByLabelText('Text')).textContent).toBe(content)
    expect(screen.getByText("Visible to the campaign's client: yes")).toBeInTheDocument()
  })

  it.each([
    [
      'propose_finding_status.false_positive',
      'Request that the finding \u201cSQLi\u201d (High severity) is marked as a false positive:',
    ],
    [
      'propose_finding_status.accepted',
      'Request that the risk of the finding \u201cSQLi\u201d (High severity) is accepted:',
    ],
    [
      'withdraw_request.false_positive',
      'Withdraw your request to mark the finding \u201cSQLi\u201d (High severity) as a false positive. It said:',
    ],
    [
      'withdraw_request.accepted',
      'Withdraw your request to accept the risk of the finding \u201cSQLi\u201d (High severity). It said:',
    ],
    [
      'draft_pentest_finding',
      'Save the pentest finding \u201cSQLi\u201d (High severity) as a draft:',
    ],
  ])('says what %s does and offers to confirm it', async (code, lead) => {
    const item = {
      ...pending,
      summary_code: `mcp.${code}`,
      summary_params: { finding: 'SQLi', severity: 'high', content: 'a text' },
    }
    fetchFn.mockImplementationOnce(async () => new Response(JSON.stringify(item), { status: 200 }))
    render(<ConfirmView id={ID} />)
    expect(await screen.findByText(lead)).toBeInTheDocument()
    expect(screen.getByLabelText('Text')).toHaveTextContent('a text')
    // A page that only files a request says so on its button.
    const press = code.startsWith('propose_finding_status') ? 'Send a request' : 'Confirm'
    expect(screen.getByRole('button', { name: press })).toBeEnabled()
  })

  const ids = Array.from({ length: 60 }, (_, i) => `id-${i}`)
  const fix = {
    ...pending,
    tool: 'report_fix',
    summary_code: 'mcp.report_fix',
    summary_params: {
      count: 60,
      by_severity: { high: ids.slice(1), critical: ids.slice(0, 1) },
      examples: ids.slice(0, 10).map((id, i) => ({
        id,
        title: `<b>Finding ${i}</b>`,
        severity: i === 0 ? 'critical' : 'high',
      })),
      content: 'patched',
      checks: true,
      checked: 60,
      tickets: false,
      automations: true,
    } as Record<string, unknown>,
  }
  const answers = (item: unknown, more: (url: string) => Response) =>
    fetchFn.mockImplementation(async (input: RequestInfo | URL) =>
      String(input).endsWith(ID)
        ? new Response(JSON.stringify(item), { status: 200 })
        : more(String(input))
    )

  it('shows how many findings are reported fixed, ten of them and what follows', async () => {
    answers(fix, (url) => {
      const asked = new URL(url, 'http://x').searchParams.get('id')?.split(',') ?? []
      const data = asked.map((id) => ({ id, title: `loaded ${id}`, severity: 'high' }))
      return new Response(JSON.stringify({ data }), { status: 200 })
    })
    render(<ConfirmView id={ID} />)
    // One line says it: how many, and what is said about them.
    expect(
      await screen.findByText('Desk Assistant wants to report 60 findings as fixed')
    ).toBeInTheDocument()
    expect(screen.queryByText(/wants to make a change/)).toBeNull()
    expect(screen.getByRole('list', { name: 'Severities' })).toHaveTextContent('1 Critical59 High')
    expect(screen.getByRole('region', { name: 'Note' })).toHaveTextContent('patched')
    const list = screen.getByRole('list', { name: 'Findings' })
    expect(list.children).toHaveLength(10)
    expect(list).toHaveTextContent('<b>Finding 0</b>')
    expect(screen.getByText('Checks these findings on their targets')).toBeInTheDocument()
    expect(screen.getByText('Starts your automations')).toBeInTheDocument()
    expect(screen.queryByText('Updates the linked tickets')).toBeNull()
    expect(screen.getByRole('button', { name: 'Confirm' })).toBeEnabled()

    fireEvent.click(screen.getByRole('button', { name: 'See all 60' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Show more (10 left)' }))
    await waitFor(() => expect(list.children).toHaveLength(60))
    expect(screen.queryByRole('button', { name: /Show more|See all/ })).toBeNull()
  })

  const withLeft = (left_out: unknown, left_examples: unknown) => ({
    ...fix,
    summary_params: { ...fix.summary_params, left_out, left_examples },
  })
  const waits = { id: 'w1', title: 'Waits for work', severity: 'low', why: 'not_in_progress' }

  it('shows what stays as it is, with the reason, beside what is reported', async () => {
    const more = ['o1', 'o2', 'o3', 'o4', 'o5']
    answers(
      withLeft({ not_in_progress: ['w1'], not_yours: more, not_found: ['x1', 'x2'] }, [waits]),
      (url) => {
        const asked = new URL(url, 'http://x').searchParams.get('id')?.split(',') ?? []
        expect(asked).not.toContain('x1')
        const data = asked.map((id) => ({ id, title: `loaded ${id}`, severity: 'high' }))
        return new Response(JSON.stringify({ data }), { status: 200 })
      }
    )
    render(<ConfirmView id={ID} />)
    expect(
      await screen.findByText('Desk Assistant wants to report 60 findings as fixed')
    ).toBeInTheDocument()
    const part = screen.getByRole('region', { name: '8 findings stay as they are' })
    expect(part).toHaveTextContent('Waits for work')
    expect(part).toHaveTextContent('Not in progress')
    expect(part).toHaveTextContent('2 not found, or not yours to open')
    expect(screen.getByRole('list', { name: 'Findings' })).not.toHaveTextContent('Waits for work')
    expect(screen.getByRole('button', { name: 'Confirm' })).toBeEnabled()
    fireEvent.click(screen.getByRole('button', { name: 'See all 6' }))
    const list = screen.getByRole('list', { name: 'Findings that stay as they are' })
    await waitFor(() => expect(list.children).toHaveLength(6))
    expect(list).toHaveTextContent('loaded o5Not yours to report')
  })

  it.each([
    ['a reason it does not know', { asleep: ['w1'] }, [waits]],
    ['a finding on both lists', { not_yours: [ids[0]] }, []],
    ['a name that is not on the list', { not_yours: ['o1'] }, [waits]],
    ['a list without its names', { not_yours: ['o1'] }, undefined],
    ['an empty list', {}, []],
  ])('does not offer Confirm with %s', async (_, left, examples) => {
    answers(withLeft(left, examples), () => new Response(null, { status: 500 }))
    render(<ConfirmView id={ID} />)
    expect(await screen.findByText(/cannot show the change in full/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull()
  })

  it('says when other people would read the comment now', async () => {
    const comment = {
      ...pending,
      summary_code: 'mcp.add_finding_comment',
      summary_params: { finding_id: ID, finding: 'SQLi', severity: 'high', content: 'a text' },
    }
    const details = { count: 1, findings: [{ id: ID, title: 'SQLi', reason: 'audience' }] }
    answers(
      comment,
      () => new Response(JSON.stringify({ code: 'CONFIRMATION_CHANGED', details }), { status: 409 })
    )
    render(<ConfirmView id={ID} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Confirm' }))
    expect(await screen.findByText(/Other people would read the comment now/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull()
  })

  it('shows the change as it is now, and marks it, also without a card', async () => {
    const request = {
      ...pending,
      summary_code: 'mcp.withdraw_request.accepted',
      summary_params: { finding: 'SQLi', severity: 'high', content: 'a text' },
    }
    const now = {
      ...request,
      digest: 'v2',
      summary_params: { ...request.summary_params, finding: 'Another title' },
    }
    answers(
      request,
      () =>
        new Response(
          JSON.stringify({ code: 'CONFIRMATION_CHANGED', details: { confirmation: now } }),
          { status: 409 }
        )
    )
    render(<ConfirmView id={ID} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Confirm' }))
    expect(await screen.findByText(/Another title/)).toBeInTheDocument()
    expect(screen.getByText(/changed since the page opened/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Confirm' })).toBeEnabled()
  })

  it('says how many are checked when it is not all of them', async () => {
    const some = { ...fix, summary_params: { ...fix.summary_params, checked: 40 } }
    answers(some, () => new Response(null, { status: 500 }))
    render(<ConfirmView id={ID} />)
    expect(
      await screen.findByText('Checks up to 40 of these findings on their targets')
    ).toBeInTheDocument()
  })

  it('says what changed when the findings are no longer as shown', async () => {
    const details = {
      count: 12,
      findings: [
        { id: 'id-1', title: 'Finding 1', reason: 'severity', now: 'critical' },
        { id: 'id-2', title: 'Finding 2', reason: 'not_allowed' },
      ],
      follows: ['tickets'],
    }
    answers(
      fix,
      () => new Response(JSON.stringify({ code: 'CONFIRMATION_CHANGED', details }), { status: 409 })
    )
    render(<ConfirmView id={ID} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Confirm' }))
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('nothing was done')
    expect(alert).toHaveTextContent('Finding 1: Has another severity')
    expect(alert).toHaveTextContent('Finding 2: Is no longer allowed by your lifecycle rules')
    expect(alert).toHaveTextContent('And 10 more')
    expect(alert).toHaveTextContent('New: Updates the linked tickets')
    expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull()
    expect(screen.queryByText('Done')).toBeNull()
  })

  it.each([
    ['too late', () => new Response(null, { status: 404 }), 'no longer open', false],
    [
      'closed to AI',
      () => new Response(JSON.stringify({ code: 'CONFIRMATION_RESTRICTED' }), { status: 409 }),
      'closed to AI applications',
      false,
    ],
    [
      'the connection has ended',
      () => new Response(JSON.stringify({ code: 'CONFIRMATION_ENDED' }), { status: 409 }),
      'no longer connected',
      false,
    ],
    ['too many changes', () => new Response(null, { status: 429 }), 'too many changes', false],
    ['a server error', () => new Response(null, { status: 503 }), 'was not saved. Try again', true],
    [
      'no connection',
      () => {
        throw new TypeError('network')
      },
      'was not saved. Try again',
      true,
    ],
  ])('tells the reason when the answer does not go through: %s', async (_, answer, text, again) => {
    answers(fix, answer)
    render(<ConfirmView id={ID} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Confirm' }))
    expect(await screen.findByText(new RegExp(text))).toBeInTheDocument()
    expect(screen.queryByText('Done')).toBeNull()
    expect(screen.queryByRole('button', { name: 'Confirm' }) !== null).toBe(again)
  })

  it.each([
    ['a number that does not add up', { count: 61 }],
    ['a value this page does not know', { emails: true }],
    ['no word on the checks', { checks: undefined }],
    ['more checks than findings', { checked: 61 }],
    ['checks without a number', { checked: undefined }],
    ['a severity nobody knows', { by_severity: { worst: ids } }],
  ])('cannot confirm a fix with %s', async (_, odd) => {
    answers(
      { ...fix, summary_params: { ...fix.summary_params, ...odd } },
      () => new Response(null, { status: 500 })
    )
    render(<ConfirmView id={ID} />)
    expect(await screen.findByRole('alert')).toHaveTextContent('cannot show the change in full')
    expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull()
  })

  it.each([
    [
      'some records',
      { status: 'used', result: { outcome: 'partly', counts: { done: 3, asked: 1, failed: 2 } } },
      ['Partly done', '3 done', '1 waiting for another person to decide', '2 failed'],
    ],
    [
      'nothing yet, a second person decides',
      { status: 'used', result: { outcome: 'done', counts: { asked: 1 } } },
      ['Waiting for approval', '1 waiting for another person to decide'],
    ],
    ['none', { status: 'used', result: { outcome: 'failed' } }, ['It did not work']],
    [
      'a sign-in it needed meanwhile',
      {
        status: 'used',
        result: {
          outcome: 'done',
          counts: { left_out: 1 },
          records: [{ id: 'f1', outcome: 'left_out', code: 'sign_in_again' }],
        },
      },
      ['It did not work', /Sign in again and ask the application once more/],
    ],
    [
      'every record left out',
      {
        status: 'used',
        result: {
          outcome: 'nothing_changed',
          counts: { left_out: 3 },
          records: [
            { id: 'f1', outcome: 'left_out', code: 'closed' },
            { id: 'f2', outcome: 'left_out', code: 'closed' },
            { id: 'f3', outcome: 'left_out', code: 'a_code_without_words' },
          ],
        },
      },
      ['Nothing changed', '2 already closed', '1 left as they are'],
    ],
    ['it was cut off', { status: 'used', result: { outcome: 'unknown' } }, ['Result not known']],
    ['nobody knows', { status: 'unknown' }, ['Result not known']],
    ['refused before', { status: 'denied' }, ['Refused']],
  ])('says what became of a change that was answered: %s', async (_, state, texts) => {
    answers({ ...pending, ...state }, () => new Response(null, { status: 500 }))
    render(<ConfirmView id={ID} />)
    for (const text of texts) expect(await screen.findByText(text)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull()
  })

  it('asks again while the change is carried out', async () => {
    vi.useFakeTimers()
    try {
      let status = { status: 'running' } as Record<string, unknown>
      fetchFn.mockImplementation(
        async () => new Response(JSON.stringify({ ...pending, ...status }), { status: 200 })
      )
      render(<ConfirmView id={ID} />)
      await act(() => vi.advanceTimersByTimeAsync(0))
      expect(screen.getByText('In progress')).toBeInTheDocument()
      status = { status: 'used', result: { outcome: 'done' } }
      await act(() => vi.advanceTimersByTimeAsync(3000))
      expect(screen.getByText('Done')).toBeInTheDocument()
      const asked = fetchFn.mock.calls.length
      await act(() => vi.advanceTimersByTimeAsync(9000))
      expect(fetchFn).toHaveBeenCalledTimes(asked)
    } finally {
      vi.useRealTimers()
    }
  })

  it('shows what became of it when the answer to the press was lost', async () => {
    let made = false
    fetchFn.mockImplementation(async (input: RequestInfo | URL) => {
      if (String(input).endsWith('/approve')) {
        made = true
        throw new TypeError('network')
      }
      return new Response(
        JSON.stringify(made ? { ...pending, status: 'used', result: { outcome: 'done' } } : pending)
      )
    })
    render(<ConfirmView id={ID} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Confirm' }))
    expect(await screen.findByText('Done')).toBeInTheDocument()
  })

  it.each([
    [true, 'Done', 2],
    [false, 'This needs you to sign in again. Nothing was done.', 1],
  ])('asks for a new sign-in and presses once more: %s', async (signedIn, text, presses) => {
    requestStepUp.mockReset()
    let ready = false
    requestStepUp.mockImplementation(async () => (ready = signedIn))
    answers(pending, () =>
      ready
        ? new Response(JSON.stringify({ ...pending, status: 'used', result: { outcome: 'done' } }))
        : new Response(JSON.stringify({ code: 'STEP_UP_REQUIRED' }), { status: 403 })
    )
    render(<ConfirmView id={ID} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Confirm' }))
    expect(await screen.findByText(text)).toBeInTheDocument()
    expect(requestStepUp).toHaveBeenCalledTimes(1)
    expect(fetchFn.mock.calls.filter(([u]) => String(u).endsWith('/approve'))).toHaveLength(presses)
  })

  const many = ['f-1', 'f-2', 'f-3']
  const rows = [
    { id: 'f-1', name: 'SQL injection', severity: 'critical', careful: 'critical' },
    { id: 'f-2', name: 'Open redirect', severity: 'medium' },
    { id: 'f-3', name: 'Weak cipher', severity: 'low' },
  ].map((r) => ({
    ...r,
    fields: [
      {
        name: 'status',
        type: 'status',
        old: [{ value: 'new' }],
        new: { value: 'false_positive' },
      },
      { name: 'reason', type: 'text', new: { value: `why ${r.id}` } },
    ],
  }))
  const ticked = {
    ...pending,
    tool: 'update_findings',
    summary_code: 'mcp.change',
    summary_params: {
      view: {
        act: 'finding.status',
        kind: 'finding',
        count: 3,
        ids: many,
        examples: rows.map(({ careful: _, ...r }) => r),
        by_record: true,
        undo: 'yes',
      },
    } as Record<string, unknown>,
  }
  const records = (list: unknown[] = rows) =>
    answers(ticked, (url) =>
      url.endsWith('/records')
        ? new Response(JSON.stringify({ records: list }), { status: 200 })
        : new Response(JSON.stringify({ ...ticked, status: 'used', result: { outcome: 'done' } }), {
            status: 200,
          })
    )
  const sent = () => {
    const call = fetchFn.mock.calls.find(([u]) => String(u).endsWith('/approve'))
    return call ? JSON.parse(String((call[1] as RequestInit).body)) : undefined
  }

  it('confirms only the records ticked, the critical one unticked at first', async () => {
    records()
    render(<ConfirmView id={ID} />)
    const boxes = async (name: string) => screen.findByRole('checkbox', { name: `Choose ${name}` })
    expect(await boxes('SQL injection')).not.toBeChecked()
    expect(await boxes('Open redirect')).toBeChecked()
    expect(screen.getByText('why f-3')).toBeInTheDocument()
    expect(screen.getByText('2 of 3 chosen')).toBeInTheDocument()
    expect(screen.getByText('Not ticked, left as they are: 1')).toBeInTheDocument()
    // The severity badge says it; the row does not say it a second time.
    expect(screen.getAllByText('Critical')).toHaveLength(1)

    fireEvent.click(await boxes('Weak cipher'))
    fireEvent.click(screen.getByRole('button', { name: 'Confirm 1' }))
    expect(await screen.findByText('Done')).toBeInTheDocument()
    expect(sent()).toEqual({ digest: 'v1', records: ['f-2'] })
  })

  it('ticks all and none, and offers nothing to confirm for none', async () => {
    records()
    render(<ConfirmView id={ID} />)
    const all = await screen.findByRole('checkbox', { name: /of 3 chosen/ })
    fireEvent.click(all)
    expect(screen.getByRole('button', { name: 'Confirm 3' })).toBeEnabled()
    expect(screen.queryByText(/will stay as they are/)).toBeNull()
    fireEvent.click(all)
    expect(screen.getByRole('button', { name: 'Confirm 0' })).toBeDisabled()
  })

  it.each([
    ['one record is missing', rows.slice(1)],
    ['a record of another change', [{ ...rows[0], id: 'zz' }, rows[1], rows[2]]],
    ['a value this page does not know', [{ ...rows[0], emails: true }, rows[1], rows[2]]],
  ])('does not offer to confirm a list when %s', async (_, list) => {
    records(list)
    render(<ConfirmView id={ID} />)
    expect(await screen.findByText('Could not load the list.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Confirm' })).toBeDisabled()
  })

  it('cannot confirm an expired request', async () => {
    fetchFn.mockImplementationOnce(
      async () =>
        new Response(JSON.stringify({ ...pending, status: 'expired', expired: true }), {
          status: 200,
        })
    )
    render(<ConfirmView id={ID} />)
    expect(await screen.findByText('This request expired.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Confirm' })).toBeDisabled()
  })

  it('says nothing to confirm for someone else or a bad link', async () => {
    fetchFn.mockImplementationOnce(async () => new Response(null, { status: 404 }))
    render(<ConfirmView id={ID} />)
    expect(await screen.findByText('Nothing to confirm')).toBeInTheDocument()
  })

  it('refuses a malformed id without calling the API', () => {
    render(<ConfirmView id="../x" />)
    expect(screen.getByText('This link is not a valid confirmation.')).toBeInTheDocument()
    expect(fetchFn).not.toHaveBeenCalled()
  })

  const decision = (code: string) => ({
    ...pending,
    tool: 'propose_finding_status',
    summary_code: code,
    summary_params: {
      finding_id: ID,
      finding: 'SQL injection',
      severity: 'critical',
      content: 'not reachable\n\nReason: not_exploitable',
    },
  })

  it('says that the press applies the decision', async () => {
    fetchFn.mockImplementationOnce(
      async () =>
        new Response(JSON.stringify(decision('mcp.decide_finding_status.false_positive')), {
          status: 200,
        })
    )
    render(<ConfirmView id={ID} />)
    expect(
      await screen.findByText(
        'Mark the finding \u201cSQL injection\u201d (Critical severity) as a false positive now:'
      )
    ).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Mark as false positive now' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull()
  })

  it('says that the press only sends a request', async () => {
    fetchFn.mockImplementationOnce(
      async () =>
        new Response(JSON.stringify(decision('mcp.propose_finding_status.false_positive')), {
          status: 200,
        })
    )
    render(<ConfirmView id={ID} />)
    expect(await screen.findByRole('button', { name: 'Send a request' })).toBeInTheDocument()
  })
})
