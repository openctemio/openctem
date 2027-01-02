import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'

import { I18nProvider } from '@/context/i18n-provider'

import { ConsentView } from '../components/consent-view'
import { isRequestId, isSafeRedirect } from '../api/consent'

const REQUEST_ID = '0199b6a0-1c2d-7e3f-8a9b-0c1d2e3f4a5b'

const tenant = {
  currentTenant: { id: 't1', slug: 'acme', name: 'Acme', role: 'member' },
  tenants: [{ id: 't1', name: 'Acme' }],
  loadTenants: vi.fn(),
  switchTeam: vi.fn(),
  isSwitching: false,
}
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => tenant }))

let own: { role: string; can_change: boolean; ask?: string[] } | undefined
let ownError: Error | undefined
// The read ended without an answer and without an error.
let accessSettled = false
const readOwn = vi.fn()
const changeAccess = vi.fn()
vi.mock('@/features/ai-access/api/use-ai-access', () => ({
  useOwnAccess: () => ({
    data: own,
    error: ownError,
    isLoading: own === undefined && !ownError && !accessSettled,
    mutate: readOwn,
  }),
  useChangeAccess: () => changeAccess,
}))
let mayOpenGuide = true
let canTurnOn = false
vi.mock('@/lib/permissions', async (original) => ({
  ...(await original<typeof import('@/lib/permissions')>()),
  useHasPermission: () => mayOpenGuide,
  useCanMutate: () => canTurnOn,
}))
vi.mock('@/hooks/use-my-user-id', () => ({ useMyUserId: () => 'me' }))

const requestPublisherAccess = vi.fn()
const allowPublisher = vi.fn()
vi.mock('../api/access-requests', () => ({
  requestPublisherAccess: (id: string) => requestPublisherAccess(id),
  allowPublisher: (id: string) => allowPublisher(id),
}))

const consent = {
  id: REQUEST_ID,
  client_name: 'Desk Assistant',
  client_id: 'https://assistant.example/oauth/client.json',
  client_kind: 'metadata_document',
  client_host: 'assistant.example',
  redirect_host: '127.0.0.1',
  redirect_uri: 'http://127.0.0.1:33418/callback',
  loopback_only: true,
  verified: true,
  scopes: [
    {
      scope: 'mcp:findings.read',
      title: 'Read findings',
      write: false,
      granted: true,
      not_allowed: false,
    },
    {
      scope: 'mcp:pentest.read',
      title: 'Read pentest campaigns',
      write: false,
      granted: false,
      not_allowed: false,
    },
  ],
  expires_at: new Date(Date.now() + 600000).toISOString(),
}

describe('ConsentView', () => {
  let fetchFn: ReturnType<typeof vi.fn>
  const assign = vi.fn()

  beforeEach(() => {
    fetchFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (url.endsWith('/approve')) {
        return new Response(
          JSON.stringify({ redirect_to: 'http://127.0.0.1:33418/callback?code=c&state=s' }),
          {
            status: 200,
          }
        )
      }
      if (url.endsWith('/deny')) {
        return new Response(JSON.stringify({ redirect_to: 'javascript:alert(1)' }), { status: 200 })
      }
      expect(init?.method ?? 'GET').toBe('GET')
      return new Response(JSON.stringify(consent), { status: 200 })
    })
    vi.stubGlobal('fetch', fetchFn)
    Object.defineProperty(window, 'location', {
      value: { ...window.location, assign },
      writable: true,
    })
    assign.mockReset()
    own = { role: 'use', can_change: false }
    ownError = undefined
    accessSettled = false
    mayOpenGuide = true
    canTurnOn = false
  })
  afterEach(() => vi.unstubAllGlobals())

  describe('how much it may do', () => {
    const scope = (name: string, granted = true) => ({
      scope: name,
      title: name,
      write: name !== 'mcp:read',
      granted,
      not_allowed: !granted,
    })
    const levels = [
      { level: 'all', scopes: ['mcp:read', 'mcp:write'] },
      { level: 'findings', scopes: ['mcp:findings.work', 'mcp:read', 'mcp:work'] },
      { level: 'propose', scopes: ['mcp:read', 'mcp:work'] },
      { level: 'read', scopes: ['mcp:read'] },
    ]
    const serve = (more: object) =>
      fetchFn.mockImplementation(async (input: RequestInfo | URL) =>
        String(input).endsWith('/approve')
          ? new Response(JSON.stringify({ redirect_to: 'http://127.0.0.1:33418/callback?code=c' }))
          : new Response(
              JSON.stringify({
                ...consent,
                scopes: [scope('mcp:read'), scope('mcp:write')],
                ...more,
              })
            )
      )
    const sent = () => {
      const call = fetchFn.mock.calls.find(([u]) => String(u).endsWith('/approve'))
      return JSON.parse(String(call?.[1]?.body ?? '{}'))
    }

    it('starts at whatever the person may do, and says what still waits', async () => {
      serve({ access_levels: levels, access_level: 'all' })
      render(<ConsentView requestId={REQUEST_ID} />)
      const all = await screen.findByRole('radio', { name: 'Do whatever you may do' })
      expect(all).toBeChecked()
      expect(screen.getByText(/Deleting for good and widening the scan scope/)).toBeInTheDocument()
      fireEvent.click(screen.getByRole('button', { name: 'Allow for Acme' }))
      await waitFor(() => expect(assign).toHaveBeenCalled())
      expect(sent().access_level).toBe('all')
    })

    it('shows what the chosen level gives, and sends it', async () => {
      serve({ access_levels: levels, access_level: 'all' })
      render(<ConsentView requestId={REQUEST_ID} />)
      fireEvent.click(await screen.findByRole('radio', { name: 'Read only' }))
      expect(screen.queryByText(/Deleting for good and widening the scan scope/)).toBeNull()
      expect(screen.queryByText('Changes data')).toBeNull()
      fireEvent.click(screen.getByRole('button', { name: 'Allow for Acme' }))
      await waitFor(() => expect(assign).toHaveBeenCalled())
      expect(sent().access_level).toBe('read')
    })

    it('starts at reading for an application nobody vouches for, and says why', async () => {
      serve({ verified: false, access_levels: levels, access_level: 'read' })
      render(<ConsentView requestId={REQUEST_ID} />)
      expect(await screen.findByRole('radio', { name: 'Read only' })).toBeChecked()
      expect(screen.getByText(/starts at Read only/)).toBeInTheDocument()
    })

    it('says that reading only takes no work, and lists that work at the other levels', async () => {
      serve({ access_levels: levels, access_level: 'all', work: { agreed: true } })
      render(<ConsentView requestId={REQUEST_ID} />)
      expect(await screen.findByText('Give work to own AI app')).toBeInTheDocument()
      fireEvent.click(screen.getByRole('radio', { name: 'Read only' }))
      expect(screen.queryByText('Give work to own AI app')).toBeNull()
      expect(screen.getByText(/takes no work/)).toBeInTheDocument()
    })

    it('names that work once when the application also asked for it', async () => {
      serve({
        scopes: [scope('mcp:read'), scope('mcp:write'), scope('mcp:work.take', false)],
        access_levels: levels,
        access_level: 'all',
        work: { agreed: true },
      })
      render(<ConsentView requestId={REQUEST_ID} />)
      expect(await screen.findAllByText('Give work to own AI app')).toHaveLength(1)
      expect(screen.queryByText('(not allowed by your organization)')).toBeNull()
    })

    it('keeps in view what the organization does not allow', async () => {
      serve({
        scopes: [scope('mcp:read'), scope('mcp:write', false)],
        access_levels: levels.slice(2),
        access_level: 'propose',
      })
      render(<ConsentView requestId={REQUEST_ID} />)
      expect(await screen.findByRole('radio', { name: 'Read, comment and propose' })).toBeChecked()
      expect(screen.getByText('(not allowed by your organization)')).toBeInTheDocument()
    })

    it('asks nothing where there is nothing to choose', async () => {
      serve({ scopes: [scope('mcp:read')] })
      render(<ConsentView requestId={REQUEST_ID} />)
      await screen.findByRole('button', { name: 'Allow for Acme' })
      expect(screen.queryByRole('radio')).toBeNull()
    })
  })

  it('names the application, its host, the return host, the organization and the access', async () => {
    render(<ConsentView requestId={REQUEST_ID} />)
    expect(await screen.findByText('Connect Desk Assistant to OpenCTEM?')).toBeInTheDocument()
    expect(screen.getByText('Published by assistant.example')).toBeInTheDocument()
    expect(screen.getByText('127.0.0.1')).toBeInTheDocument()
    expect(screen.getByText('Acme')).toBeInTheDocument()
    expect(
      screen.getByText('Read findings, vulnerabilities, priorities and remediation groups')
    ).toBeInTheDocument()
    // Loopback-only clients carry the impersonation warning.
    expect(screen.getByText('Only continue if you started this')).toBeInTheDocument()
    expect(String(fetchFn.mock.calls[0][0])).toBe(`/api/v1/oauth/requests/${REQUEST_ID}`)
  })

  it.each(['stored', 'shipped'])('names the day of a %s description', async (source) => {
    fetchFn.mockImplementationOnce(
      async () =>
        new Response(
          JSON.stringify({ ...consent, document: source, document_date: '2026-12-20' }),
          { status: 200 }
        )
    )
    render(<ConsentView requestId={REQUEST_ID} />)
    expect(
      await screen.findByText(
        /could not read the publisher's page\. It used the description from .*20.*2026/
      )
    ).toBeInTheDocument()
  })

  it('says nothing about a description read from the publisher', async () => {
    fetchFn.mockImplementationOnce(
      async () =>
        new Response(
          JSON.stringify({ ...consent, document: 'published', document_date: '2026-12-29' }),
          { status: 200 }
        )
    )
    render(<ConsentView requestId={REQUEST_ID} />)
    expect(await screen.findByText('Published by assistant.example')).toBeInTheDocument()
    expect(screen.queryByText(/could not read the publisher/)).toBeNull()
  })

  it('stops for who cannot use AI: whom to ask, and no Allow', async () => {
    own = { role: 'none', can_change: false, ask: ['Dana Example'] }
    render(<ConsentView requestId={REQUEST_ID} />)
    expect(await screen.findByText('You cannot use AI yet')).toBeInTheDocument()
    expect(screen.getByText('Ask one of them for it: Dana Example.')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Allow for Acme' })).toBeNull()
    expect(screen.getByRole('button', { name: 'Cancel' })).toBeEnabled()
  })

  it('goes on once who may change the list has added themselves', async () => {
    own = { role: 'none', can_change: true }
    changeAccess.mockResolvedValue(1)
    const { rerender } = render(<ConsentView requestId={REQUEST_ID} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Assign to me' }))
    await waitFor(() =>
      expect(changeAccess).toHaveBeenCalledWith({
        role: 'use',
        entries: [{ kind: 'person', id: 'me' }],
      })
    )
    own = { role: 'use', can_change: true }
    rerender(<ConsentView requestId={REQUEST_ID} />)
    fireEvent.click(screen.getByRole('button', { name: 'Allow for Acme' }))
    await waitFor(() => expect(assign).toHaveBeenCalled())
  })

  it('offers no Allow to press while that is not known', async () => {
    own = undefined
    render(<ConsentView requestId={REQUEST_ID} />)
    expect(await screen.findByRole('button', { name: 'Allow for Acme' })).toBeDisabled()
  })

  it('shows a failed read with a retry, and no Allow until it answers', async () => {
    own = undefined
    ownError = new TypeError('Failed to fetch')
    const { rerender } = render(<ConsentView requestId={REQUEST_ID} />)
    expect(await screen.findByText("Couldn't load your AI access")).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Allow for Acme' })).toBeNull()
    expect(screen.getByRole('button', { name: 'Cancel' })).toBeEnabled()
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(readOwn).toHaveBeenCalled()
    own = { role: 'use', can_change: false }
    ownError = undefined
    rerender(<ConsentView requestId={REQUEST_ID} />)
    expect(screen.getByRole('button', { name: 'Allow for Acme' })).toBeEnabled()
  })

  it('posts the approval with the CSRF header and follows the returned address', async () => {
    document.cookie = 'csrf_token=tok123; path=/'
    render(<ConsentView requestId={REQUEST_ID} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Allow for Acme' }))
    await waitFor(() =>
      expect(assign).toHaveBeenCalledWith('http://127.0.0.1:33418/callback?code=c&state=s')
    )
    const [url, init] = fetchFn.mock.calls[1] as [string, RequestInit]
    expect(url).toBe(`/api/v1/oauth/requests/${REQUEST_ID}/approve`)
    expect(init.method).toBe('POST')
    expect(new Headers(init.headers).get('X-CSRF-Token')).toBe('tok123')
  })

  it('offers no separate choice for all organization data and says what it reads', async () => {
    fetchFn.mockImplementationOnce(
      async () =>
        new Response(
          JSON.stringify({ ...consent, reach: 'follows_person', reads_all_data: true }),
          {
            status: 200,
          }
        )
    )
    render(<ConsentView requestId={REQUEST_ID} />)
    expect(await screen.findByText(/^Reads what you can read in the console/)).toBeInTheDocument()
    expect(screen.queryByLabelText('Allow access to all organization data')).toBeNull()
  })

  it('offers details of findings to a terminal sign-in and sends the tick', async () => {
    fetchFn.mockImplementationOnce(
      async () =>
        new Response(
          JSON.stringify({
            ...consent,
            client_id: 'octc_terminal',
            flow: 'device',
            verified: false,
            finding_details_available: true,
          }),
          { status: 200 }
        )
    )
    render(<ConsentView requestId={REQUEST_ID} />)
    fireEvent.click(
      await screen.findByRole('checkbox', { name: 'Allow details and evidence of findings' })
    )
    fireEvent.click(screen.getByRole('button', { name: 'Allow for Acme' }))
    await waitFor(() => expect(fetchFn.mock.calls.length).toBeGreaterThan(1))
    const [, init] = fetchFn.mock.calls[1] as [string, RequestInit]
    expect(JSON.parse(String(init.body))).toEqual({ finding_details: true })
  })

  it('says why details of findings are not offered', async () => {
    fetchFn.mockImplementationOnce(
      async () =>
        new Response(
          JSON.stringify({ ...consent, finding_details_unavailable: 'unverified_application' }),
          { status: 200 }
        )
    )
    render(<ConsentView requestId={REQUEST_ID} />)
    expect(
      await screen.findByText(/will not get details and evidence of findings/)
    ).toBeInTheDocument()
  })

  it('sends details of findings only when offered and checked', async () => {
    fetchFn.mockImplementationOnce(
      async () =>
        new Response(JSON.stringify({ ...consent, finding_details_available: true }), {
          status: 200,
        })
    )
    render(<ConsentView requestId={REQUEST_ID} />)
    const box = await screen.findByRole('checkbox', {
      name: 'Allow details and evidence of findings',
    })
    expect(box).not.toBeChecked()
    fireEvent.click(box)
    fireEvent.click(screen.getByRole('button', { name: 'Allow for Acme' }))
    await waitFor(() => expect(assign).toHaveBeenCalled())
    const [, init] = fetchFn.mock.calls[1] as [string, RequestInit]
    expect(JSON.parse(String(init.body))).toEqual({ finding_details: true })
  })

  it('does not offer details of findings when the organization does not allow them', async () => {
    render(<ConsentView requestId={REQUEST_ID} />)
    await screen.findByRole('button', { name: 'Allow for Acme' })
    expect(screen.queryByLabelText('Allow details and evidence of findings')).toBeNull()
  })

  describe('"Read for you" beside narrower reading', () => {
    const wide = {
      scope: 'mcp:read',
      title: 'Read for you',
      write: false,
      granted: true,
      not_allowed: false,
    }
    const NAME = 'Read what you may read yourself'
    const open = async (over: object) => {
      fetchFn.mockImplementationOnce(
        async () =>
          new Response(JSON.stringify({ ...consent, scopes: [...consent.scopes, wide], ...over }), {
            status: 200,
          })
      )
      render(<ConsentView requestId={REQUEST_ID} />)
      await screen.findByRole('button', { name: 'Allow for Acme' })
    }
    const sent = async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Allow for Acme' }))
      await waitFor(() => expect(assign).toHaveBeenCalled())
      const [, init] = fetchFn.mock.calls[1] as [string, RequestInit]
      return init.body === undefined ? undefined : JSON.parse(String(init.body))
    }

    it('is the first line, starts ticked and says what taking it away means', async () => {
      await open({ wide_read_available: true, wide_read: true })
      const box = screen.getByRole('checkbox', { name: NAME })
      expect(box).toBeChecked()
      expect(box).toHaveAccessibleDescription(
        'Not included: administration and secrets. Without it, the application reads only: findings.'
      )
      expect(screen.getAllByRole('listitem')[0]).toContainElement(box)
      expect(await sent()).toEqual({ wide_read: true })
    })

    it('names the narrower reading in its text, and lists only the rest', async () => {
      const line = (scope: string, granted = true) => ({
        scope,
        title: 'x',
        write: !scope.endsWith('.read'),
        granted,
        not_allowed: false,
      })
      const scopes = [
        line('mcp:assets.read'),
        line('mcp:scope.read'),
        line('mcp:tasks.read'),
        line('mcp:pentest.read', false),
        line('mcp:work'),
        wide,
      ]
      await open({ scopes, wide_read_available: true, wide_read: true })
      const box = screen.getByRole('checkbox', { name: NAME })
      const says = 'Without it, the application reads only: assets, scope, remediation tasks.'
      expect(box).toHaveAccessibleDescription(`Not included: administration and secrets. ${says}`)
      // Three lines: the choice, what is not granted, what changes data.
      const lines = screen.getAllByRole('listitem')
      expect(lines).toHaveLength(3)
      expect(lines[1]).toHaveTextContent(/pentest campaigns.*not granted/)
      expect(lines[2]).toHaveTextContent(/Comment, report fixes.*Changes data/)
      // The same text when it is taken away, so nothing on the page moves.
      fireEvent.click(box)
      expect(screen.getByText(says)).toBeInTheDocument()
      expect(screen.getAllByRole('listitem')).toHaveLength(3)
    })

    it('lists every reading when there is nothing to choose', async () => {
      await open({ wide_read_available: false })
      expect(screen.getAllByRole('listitem')).toHaveLength(3)
      expect(screen.queryByText(/reads only:/)).toBeNull()
    })

    it('sends the answer when it is taken away', async () => {
      await open({ wide_read_available: true, wide_read: true })
      fireEvent.click(screen.getByRole('checkbox', { name: NAME }))
      expect(await sent()).toEqual({ wide_read: false })
    })

    it('starts from the last answer', async () => {
      await open({ wide_read_available: true, wide_read: false })
      expect(screen.getByRole('checkbox', { name: NAME })).not.toBeChecked()
      expect(await sent()).toEqual({ wide_read: false })
    })

    it('is a plain line when there is nothing to choose', async () => {
      await open({ wide_read_available: false, wide_read: false })
      expect(screen.getByText(NAME)).toBeInTheDocument()
      expect(screen.queryByRole('checkbox', { name: NAME })).toBeNull()
      expect(screen.getByText('Not included: administration and secrets.')).toBeInTheDocument()
      expect(await sent()).toBeUndefined()
    })
  })

  it('says on the page what "Work for you" leaves out and what always waits', async () => {
    const write = { scope: 'mcp:write', title: 'x', write: true, granted: true, not_allowed: false }
    fetchFn.mockImplementationOnce(
      async () => new Response(JSON.stringify({ ...consent, scopes: [write] }), { status: 200 })
    )
    render(<ConsentView requestId={REQUEST_ID} />)
    expect(await screen.findByText('Make changes you may make yourself')).toBeInTheDocument()
    expect(
      screen.getByText(
        "Not included: administration, approvals, secrets and starting your organization's AI."
      )
    ).toBeInTheDocument()
    expect(
      screen.getByText('Deleting for good and widening the scan scope always ask first.')
    ).toBeInTheDocument()
  })

  it('sends no body when nothing is ticked', async () => {
    render(<ConsentView requestId={REQUEST_ID} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Allow for Acme' }))
    await waitFor(() => expect(assign).toHaveBeenCalled())
    const [, init] = fetchFn.mock.calls[1] as [string, RequestInit]
    expect(init.body).toBeUndefined()
  })

  it('never navigates to a non-http address', async () => {
    render(<ConsentView requestId={REQUEST_ID} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Cancel' }))
    expect(await screen.findByText('Could not complete the request.')).toBeInTheDocument()
    expect(assign).not.toHaveBeenCalled()
  })

  it('refuses a malformed request id without calling the API', () => {
    render(<ConsentView requestId="../../api-keys" />)
    expect(screen.getByText('This link is not a valid connection request.')).toBeInTheDocument()
    expect(fetchFn).not.toHaveBeenCalled()
  })

  it('marks a self-registered client unverified', async () => {
    fetchFn.mockImplementationOnce(
      async () =>
        new Response(
          JSON.stringify({
            ...consent,
            client_kind: 'dynamic',
            client_host: undefined,
            verified: false,
          }),
          { status: 200 }
        )
    )
    render(<ConsentView requestId={REQUEST_ID} />)
    expect(await screen.findByText('Unverified application')).toBeInTheDocument()
  })

  it('lets a member ask for a publisher the organization has not approved', async () => {
    requestPublisherAccess.mockReset().mockResolvedValue(undefined)
    fetchFn.mockImplementationOnce(
      async () =>
        new Response(
          JSON.stringify({
            ...consent,
            verified: false,
            blocked: 'client_not_allowed',
            requestable: true,
            can_allow: false,
          }),
          { status: 200 }
        )
    )
    render(<ConsentView requestId={REQUEST_ID} />)
    expect(
      await screen.findByText('Your organization has not approved this application')
    ).toBeInTheDocument()
    expect(
      screen.getByText(/published by assistant\.example need an administrator/)
    ).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Allow for Acme' })).toBeDisabled()
    expect(screen.queryByRole('button', { name: /Allow assistant\.example/ })).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Request access' }))
    expect(await screen.findByText(/Request sent/)).toBeInTheDocument()
    expect(requestPublisherAccess).toHaveBeenCalledWith(REQUEST_ID)
  })

  it('shows a request that is already waiting', async () => {
    fetchFn.mockImplementationOnce(
      async () =>
        new Response(
          JSON.stringify({
            ...consent,
            verified: false,
            blocked: 'client_not_allowed',
            requestable: true,
            access_requested: true,
          }),
          { status: 200 }
        )
    )
    render(<ConsentView requestId={REQUEST_ID} />)
    expect(await screen.findByText(/Request sent/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Request access' })).toBeNull()
  })

  it('lets someone who may change the policy approve the publisher here', async () => {
    allowPublisher.mockReset().mockResolvedValue(undefined)
    const blocked = {
      ...consent,
      verified: false,
      blocked: 'client_not_allowed',
      requestable: true,
      can_allow: true,
    }
    fetchFn
      .mockImplementationOnce(async () => new Response(JSON.stringify(blocked), { status: 200 }))
      .mockImplementationOnce(
        async () => new Response(JSON.stringify({ ...consent, verified: true }), { status: 200 })
      )
    render(<ConsentView requestId={REQUEST_ID} />)
    const allowHere = await screen.findByRole('button', {
      name: 'Allow assistant.example for Acme',
    })
    // Outline, no icon: the teal Allow stays the screen's one filled action.
    expect(allowHere).toHaveAttribute('data-variant', 'outline')
    expect(allowHere.querySelector('svg')).toBeNull()
    const filled = [...document.querySelectorAll('[data-slot=button]')].filter((b) =>
      ['default', 'signal'].includes(b.getAttribute('data-variant') ?? '')
    )
    expect(filled.map((b) => b.textContent)).toEqual(['Allow for Acme'])
    fireEvent.click(allowHere)
    // The confirmation names the publisher before anything changes.
    expect(
      await screen.findByText('Approve applications published by assistant.example?')
    ).toBeInTheDocument()
    expect(allowPublisher).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Approve' }))
    await waitFor(() => expect(allowPublisher).toHaveBeenCalledWith(REQUEST_ID))
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Allow for Acme' })).toBeEnabled()
    )
  })

  it('offers no request when the organization turned AI assistants off', async () => {
    fetchFn.mockImplementationOnce(
      async () =>
        new Response(JSON.stringify({ ...consent, blocked: 'mcp_disabled' }), { status: 200 })
    )
    render(<ConsentView requestId={REQUEST_ID} />)
    expect(await screen.findByText('AI assistants are turned off')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Request access' })).toBeNull()
    expect(screen.getByText(/An administrator can turn them on\./)).toBeVisible()
    expect(screen.queryByRole('link', { name: 'Turn on in Policy' })).toBeNull()
    expect(screen.getByRole('button', { name: 'Allow for Acme' })).toBeDisabled()
  })

  it('leads who may turn AI assistants on to the setting', async () => {
    canTurnOn = true
    fetchFn.mockImplementationOnce(
      async () =>
        new Response(JSON.stringify({ ...consent, blocked: 'mcp_disabled' }), { status: 200 })
    )
    render(<ConsentView requestId={REQUEST_ID} />)
    expect(await screen.findByRole('link', { name: 'Turn on in Policy' })).toHaveAttribute(
      'href',
      '/settings/mcp?tab=policy'
    )
  })

  // Every way the four answers of the server can meet: either Allow can be
  // pressed, or exactly one reason stands on the page.
  describe('Allow, or one reason', () => {
    const REASONS = [
      /AI assistants are turned off/,
      /has not approved this application/,
      /You cannot use AI yet/,
      /Couldn't load your AI access/,
      /allows none of what this application asks for/,
      /asks for nothing you can allow here/,
    ]
    const some = consent.scopes
    const none = some.map((s) => ({ ...s, granted: false }))
    const READ = [{ level: 'read', scopes: [some[0].scope] }]
    // A request that names no scope: the server lists what it offers.
    const offered = (given: (write: boolean) => boolean) =>
      ['assets.read', 'findings.read', 'pentest.read', 'read', 'tasks.read', 'write'].map((s) => ({
        scope: `mcp:${s}`,
        title: s,
        write: s === 'write',
        granted: given(s === 'write'),
        not_allowed: false,
      }))
    const EVERY = [
      { level: 'all', scopes: ['mcp:read', 'mcp:write'] },
      { level: 'read', scopes: ['mcp:read'] },
    ]
    const cases = [undefined, 'mcp_disabled', 'client_not_allowed', 'device_flow_disabled'].flatMap(
      (blocked) =>
        ['use', 'work', 'none', 'unread', 'unknown'].flatMap((access) =>
          [
            { scopes: some },
            { scopes: some, access_levels: READ, access_level: 'read' },
            { scopes: none },
            { scopes: [] },
            { scopes: [], work: { agreed: false } },
            { scopes: [], work: { agreed: true } },
            { scopes: offered(() => true), access_levels: EVERY, access_level: 'all' },
            { scopes: offered(() => true), access_levels: EVERY, access_level: 'read' },
            { scopes: offered((write) => !write) },
            { scopes: offered(() => false) },
          ].flatMap((asked) => ['code', 'device'].map((flow) => ({ blocked, access, asked, flow })))
        )
    )

    it.each(cases)('$blocked $access $asked $flow', async ({ blocked, access, asked, flow }) => {
      own = ['use', 'work', 'none'].includes(access)
        ? { role: access, can_change: false }
        : undefined
      ownError = access === 'unread' ? new TypeError('Failed to fetch') : undefined
      accessSettled = access === 'unknown'
      fetchFn.mockImplementationOnce(
        async () => new Response(JSON.stringify({ ...consent, ...asked, blocked, flow }))
      )
      const { container } = render(<ConsentView requestId={REQUEST_ID} />)
      await screen.findByRole('button', { name: 'Cancel' })
      const allow = screen.queryByRole('button', { name: 'Allow for Acme' })
      const text = container.textContent ?? ''
      const said = REASONS.filter((r) => r.test(text))
      expect(said).toHaveLength(allow && !allow.hasAttribute('disabled') ? 0 : 1)
    })
  })

  describe('none of what it asks for', () => {
    const NONE = /allows none of what this application asks for\. Ask an administrator\./
    const nothing = { ...consent, scopes: consent.scopes.map((s) => ({ ...s, granted: false })) }
    const answer = (body: unknown) =>
      fetchFn.mockImplementationOnce(async () => new Response(JSON.stringify(body)))

    it('says why Allow cannot be pressed and whom to ask', async () => {
      answer(nothing)
      render(<ConsentView requestId={REQUEST_ID} />)
      expect(await screen.findByText(NONE)).toBeVisible()
      expect(screen.getByRole('button', { name: 'Allow for Acme' })).toBeDisabled()
    })

    it('is not said while something can be allowed', async () => {
      render(<ConsentView requestId={REQUEST_ID} />)
      expect(await screen.findByRole('button', { name: 'Allow for Acme' })).toBeEnabled()
      expect(screen.queryByText(NONE)).toBeNull()
    })

    it('is not said beside another reason', async () => {
      answer({ ...nothing, blocked: 'mcp_disabled' })
      render(<ConsentView requestId={REQUEST_ID} />)
      expect(await screen.findByText('AI assistants are turned off')).toBeVisible()
      expect(screen.queryByText(NONE)).toBeNull()
    })
  })

  it('is translated', async () => {
    render(
      <I18nProvider locale="vi">
        <ConsentView requestId={REQUEST_ID} />
      </I18nProvider>
    )
    expect(await screen.findByText('Kết nối Desk Assistant với OpenCTEM?')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Cho phép vào Acme' })).toBeInTheDocument()
  })

  it.each([
    [
      'en',
      'mcp:work',
      'Comment, report fixes, send requests',
      'It can also take back your own requests.',
    ],
    [
      'en',
      'mcp:findings.work',
      'Work on findings for you',
      'Confirm, assign, change severity, create fix tasks, ask for a re-check.',
    ],
    [
      'vi',
      'mcp:findings.work',
      'Xử lý phát hiện thay bạn',
      'Xác nhận, giao, đổi mức độ, tạo công việc khắc phục, xin kiểm tra lại.',
    ],
    [
      'vi',
      'mcp:work',
      'Bình luận, báo đã sửa, gửi yêu cầu',
      'Ứng dụng cũng rút lại được yêu cầu của chính bạn.',
    ],
  ] as const)(
    'names every act of a scope that works for the person (%s, %s)',
    async (locale, scope, title, line) => {
      const work = {
        scope,
        title: 'from the server',
        write: true,
        granted: true,
        not_allowed: false,
      }
      fetchFn.mockImplementationOnce(
        async () =>
          new Response(JSON.stringify({ ...consent, scopes: [...consent.scopes, work] }), {
            status: 200,
          })
      )
      render(
        <I18nProvider locale={locale}>
          <ConsentView requestId={REQUEST_ID} />
        </I18nProvider>
      )
      const act = (await screen.findByText(new RegExp(title))).closest('li')
      expect(act).toHaveTextContent(title)
      // Its lines stand below each other, without a space in the text.
      expect(act?.textContent?.replace(/\s/g, '')).toContain(line.replace(/\s/g, ''))
    }
  )

  const showWith = (more: object) => {
    const write = { scope: 'mcp:write', title: 'x', write: true, granted: true, not_allowed: false }
    fetchFn.mockImplementationOnce(
      async () =>
        new Response(JSON.stringify({ ...consent, scopes: [write], ...more }), { status: 200 })
    )
    render(<ConsentView requestId={REQUEST_ID} />)
    return screen.findByText('This application can change data')
  }
  const approvedBody = async () => {
    fireEvent.click(await screen.findByRole('button', { name: 'Allow for Acme' }))
    await waitFor(() => expect(fetchFn.mock.calls.length).toBeGreaterThan(1))
    const post = fetchFn.mock.calls.find(([, init]) => (init as RequestInit).method === 'POST')
    const body = (post?.[1] as RequestInit | undefined)?.body
    return body ? JSON.parse(body as string) : undefined
  }

  const askBox = () => screen.getByRole('checkbox', { name: 'Ask me before each change' })

  it('says changes run at once, offers to be asked unticked, and says so when allowed', async () => {
    await showWith({ changes: 'at_once' })
    expect(screen.getByText('It makes changes at once, in your name.')).toBeInTheDocument()
    expect(askBox()).not.toBeChecked()
    expect((await approvedBody())?.ask_before_changes).toBe(false)
  })

  it('sends the choice to be asked before each change', async () => {
    await showWith({ changes: 'at_once' })
    fireEvent.click(askBox())
    expect((await approvedBody())?.ask_before_changes).toBe(true)
  })

  it('ticks the box as the last connection was, and lets the person clear it', async () => {
    await showWith({ changes: 'at_once', asks_already: true })
    expect(askBox()).toBeChecked()
    expect(askBox()).toBeEnabled()
    expect(screen.getByText(/you chose this for your last connection/)).toBeInTheDocument()
    fireEvent.click(askBox())
    expect(askBox()).not.toBeChecked()
    // The note says why the box is on, so it goes when the box is cleared.
    expect(screen.queryByText(/you chose this for your last connection/)).toBeNull()
    expect((await approvedBody())?.ask_before_changes).toBe(false)
  })

  const AT_ONCE = 'It makes changes at once, in your name.'
  const ASKS = 'It asks you before each change.'

  it('warns that it asks while the box starts ticked', async () => {
    await showWith({ changes: 'at_once', asks_already: true })
    expect(screen.getByText(ASKS)).toBeInTheDocument()
    expect(screen.queryByText(AT_ONCE)).toBeNull()
  })

  it('warns as the box is now, each time it is ticked or cleared', async () => {
    await showWith({ changes: 'at_once' })
    expect(screen.getByText(AT_ONCE)).toBeInTheDocument()
    expect(screen.queryByText(ASKS)).toBeNull()
    fireEvent.click(askBox())
    expect(screen.getByText(ASKS)).toBeInTheDocument()
    expect(screen.queryByText(AT_ONCE)).toBeNull()
    fireEvent.click(askBox())
    expect(screen.getByText(AT_ONCE)).toBeInTheDocument()
    expect(screen.queryByText(ASKS)).toBeNull()
  })

  it('keeps the box as the last connection was when it is left alone', async () => {
    await showWith({ changes: 'at_once', asks_already: true })
    expect((await approvedBody())?.ask_before_changes).toBe(true)
  })

  it.each([
    ['ask', 'Your organization requires your approval in OpenCTEM for each change.'],
    ['read_only', 'Your organization lets AI applications only read for now.'],
    // Not said by the server: nothing is promised.
    [undefined, 'Your organization lets AI applications only read for now.'],
  ])('has nothing to choose when the organization says %s', async (changes, says) => {
    // A last choice to be asked changes nothing where the organization decides.
    await showWith({ changes, asks_already: true })
    expect(screen.getByText(says)).toBeInTheDocument()
    expect(screen.queryByText('It asks you before each change.')).toBeNull()
    expect(screen.queryByText('It makes changes at once, in your name.')).toBeNull()
    expect(screen.queryByRole('checkbox', { name: 'Ask me before each change' })).toBeNull()
    // No box, nothing said: the server keeps the last choice.
    expect((await approvedBody())?.ask_before_changes).toBeUndefined()
  })

  it.each([
    ['en', 'mcp:findings.comment', 'Add comments to findings'],
    ['vi', 'mcp:findings.comment', 'Thêm bình luận vào phát hiện'],
  ] as const)(
    'names what is asked for without promising a question (%s, %s)',
    async (locale, scope, name) => {
      const line = {
        scope,
        title: 'x',
        write: true,
        granted: true,
        not_allowed: false,
      }
      fetchFn.mockImplementationOnce(
        async () => new Response(JSON.stringify({ ...consent, scopes: [line] }), { status: 200 })
      )
      render(
        <I18nProvider locale={locale}>
          <ConsentView requestId={REQUEST_ID} />
        </I18nProvider>
      )
      expect(await screen.findByText(name)).toBeInTheDocument()
    }
  )

  it.each([
    [
      'en',
      'Propose false positives and accepted risks',
      'It can also withdraw your own proposals.',
    ],
    [
      'vi',
      'Đề xuất dương tính giả và chấp nhận rủi ro',
      'Ứng dụng cũng rút lại được đề xuất của chính bạn.',
    ],
  ] as const)(
    'names the propose scope and the withdrawal without promising who decides (%s)',
    async (locale, name, withdrawal) => {
      const propose = {
        scope: 'mcp:findings.propose',
        title: 'x',
        write: true,
        granted: true,
        not_allowed: false,
      }
      fetchFn.mockImplementationOnce(
        async () => new Response(JSON.stringify({ ...consent, scopes: [propose] }), { status: 200 })
      )
      render(
        <I18nProvider locale={locale}>
          <ConsentView requestId={REQUEST_ID} />
        </I18nProvider>
      )
      expect(await screen.findByText(name)).toBeInTheDocument()
      expect(screen.getByText(withdrawal)).toBeInTheDocument()
    }
  )

  it('says nothing more about a scope that is not granted', async () => {
    const no = (scope: string) => ({
      scope,
      title: 'x',
      write: scope !== 'mcp:read',
      granted: false,
      not_allowed: true,
    })
    const scopes = [...consent.scopes, no('mcp:read'), no('mcp:work'), no('mcp:write')]
    fetchFn.mockImplementationOnce(
      async () =>
        new Response(JSON.stringify({ ...consent, scopes, wide_read_available: true }), {
          status: 200,
        })
    )
    render(<ConsentView requestId={REQUEST_ID} />)
    // Named as not granted, with none of the lines on what they allow or leave out.
    expect(await screen.findByText(/Make changes you may make yourself/)).toBeInTheDocument()
    expect(screen.queryByText('It can also take back your own requests.')).toBeNull()
    expect(screen.queryByText(/^Not included:/)).toBeNull()
    expect(screen.queryByText(/always ask first/)).toBeNull()
    expect(screen.queryByRole('checkbox', { name: 'Read what you may read yourself' })).toBeNull()
  })

  it('cannot allow when nothing would be granted', async () => {
    fetchFn.mockImplementationOnce(
      async () =>
        new Response(
          JSON.stringify({
            ...consent,
            scopes: consent.scopes.map((s) => ({ ...s, granted: false })),
          }),
          {
            status: 200,
          }
        )
    )
    render(<ConsentView requestId={REQUEST_ID} />)
    expect(await screen.findByRole('button', { name: 'Allow for Acme' })).toBeDisabled()
  })

  describe('the way back to an application on another machine', () => {
    const ask = { name: 'Is the application on another machine?' }
    const show = async (change: object) => {
      fetchFn.mockImplementationOnce(
        async () => new Response(JSON.stringify({ ...consent, ...change }), { status: 200 })
      )
      render(<ConsentView requestId={REQUEST_ID} />)
      return screen.findByRole('button', { name: 'Allow for Acme' })
    }

    it.each([
      ['http://localhost:8765/callback', 'localhost'],
      ['http://127.0.0.1:33418/callback', '127.0.0.1'],
      ['http://[::1]:33418/callback', '::1'],
    ])('stands folded above the buttons for %s', async (redirect_uri, redirect_host) => {
      const allow = await show({ redirect_uri, redirect_host })
      const line = screen.getByRole('button', ask)
      expect(line).toHaveAttribute('aria-expanded', 'false')
      expect(line.compareDocumentPosition(allow) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
      expect(screen.queryByText(/does not load/)).toBeNull()
      fireEvent.click(line)
      expect(screen.getByText(/The next page does not load. That is right./)).toBeVisible()
      expect(screen.getByText(/Copy the whole address of that page.*within 1 minute/)).toBeVisible()
      expect(screen.getByText(/Send that address to nobody/)).toBeVisible()
    })

    it('leads to every way to sign in, and keeps this request open', async () => {
      await show({})
      fireEvent.click(screen.getByRole('button', ask))
      const link = screen.getByRole('link', { name: /Other ways to sign in/ })
      expect(link).toHaveAttribute('href', '/settings/mcp?machine=other&signin=paste')
      expect(link).toHaveAttribute('target', '_blank')
    })

    it('has no link for who may not open that page', async () => {
      mayOpenGuide = false
      await show({})
      fireEvent.click(screen.getByRole('button', ask))
      expect(screen.queryByRole('link', { name: /Other ways to sign in/ })).toBeNull()
    })

    it.each([
      [
        'a page on the web',
        { redirect_uri: 'https://app.example/cb', redirect_host: 'app.example' },
      ],
      [
        'a name that only begins like it',
        {
          redirect_uri: 'http://localhost.example.com/cb',
          redirect_host: 'localhost.example.com',
          loopback_only: false,
        },
      ],
      [
        'an application opened by its own link',
        { redirect_uri: 'editor://localhost/cb', redirect_host: 'localhost' },
      ],
      [
        'an address and a host that differ',
        { redirect_uri: 'https://app.example/cb?at=localhost', redirect_host: 'localhost' },
      ],
      ['no address', { redirect_uri: '', redirect_host: 'localhost' }],
      ['a terminal with a code', { flow: 'device' }],
    ])('says nothing for %s', async (_, change) => {
      await show(change)
      expect(screen.queryByRole('button', ask)).toBeNull()
    })

    it('says nothing where Allow cannot be pressed', async () => {
      await show({ blocked: 'client_not_allowed' })
      expect(screen.queryByRole('button', ask)).toBeNull()
    })
  })
})

describe('consent helpers', () => {
  it('accepts only http(s) redirects', () => {
    expect(isSafeRedirect('https://app.example/cb?code=1')).toBe(true)
    expect(isSafeRedirect('http://127.0.0.1:5000/cb')).toBe(true)
    expect(isSafeRedirect('javascript:alert(1)')).toBe(false)
    expect(isSafeRedirect('data:text/html,x')).toBe(false)
    expect(isSafeRedirect('/relative')).toBe(false)
  })

  it('accepts only UUID request ids', () => {
    expect(isRequestId(REQUEST_ID)).toBe(true)
    expect(isRequestId('x')).toBe(false)
    expect(isRequestId(null)).toBe(false)
  })
})
