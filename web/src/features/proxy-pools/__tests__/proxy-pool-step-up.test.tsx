import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { StepUpDialogHost } from '@/components/step-up-dialog'

import {
  createProxyPool,
  deleteProxyPool,
  saveProxyEndpoints,
  setProxyAssignment,
  updateProxyEndpoint,
  updateProxyPool,
} from '../api/use-proxy-pools'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver
Element.prototype.scrollIntoView ??= () => {}

function json(status: number, body: unknown) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })
}

// Every change that moves where scan traffic goes asks the person to confirm
// their identity again; the shared client opens the one dialog and, once
// confirmed, sends the same change again.
describe('Proxy pool changes behind the identity confirmation', () => {
  const fetchMock = vi.fn()
  beforeEach(() => vi.stubGlobal('fetch', fetchMock))
  afterEach(() => {
    vi.unstubAllGlobals()
    fetchMock.mockReset()
  })

  const changes: [string, () => Promise<unknown>][] = [
    [
      'create a pool',
      () => createProxyPool({ name: 'edge', endpoints_text: 'http://10.0.0.1:3128' }),
    ],
    ['update a pool', () => updateProxyPool('p1', { is_default: true })],
    ['replace endpoints', () => saveProxyEndpoints('p1', 'http://10.0.0.1:3128')],
    ['update one endpoint', () => updateProxyEndpoint('p1', 'e1', { enabled: false })],
    ['assign a sensor', () => setProxyAssignment('s1', { mode: 'direct' })],
    ['delete a pool', () => deleteProxyPool('p1')],
  ]

  it.each(changes)(
    'asks, then sends the change again: %s',
    async (_name, run) => {
      let changeCalls = 0
      fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
        const u = String(url)
        if (u.endsWith('/api/v1/auth/step-up')) {
          return init?.method === 'POST'
            ? json(200, { valid_until: '2026-12-10T20:00:00Z', window_seconds: 600 })
            : json(200, { method: 'totp', window_seconds: 600 })
        }
        changeCalls++
        return changeCalls === 1
          ? json(403, {
              code: 'STEP_UP_REQUIRED',
              message: 'confirm it is you',
              details: { tier: 'critical', mode: 'once_per_window', window_seconds: 600 },
            })
          : json(200, { id: 'p1' })
      })
      const user = userEvent.setup()
      render(<StepUpDialogHost />)
      const done = run()
      await user.type(await screen.findByLabelText('Code from your authenticator app'), '123456')
      await done
      await waitFor(() => expect(changeCalls).toBe(2))
    },
    30_000
  )
})
