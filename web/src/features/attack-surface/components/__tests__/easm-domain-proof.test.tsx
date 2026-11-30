/**
 * Scope › Domain proof (owner report 2026-11-30): one search in the list
 * toolbar, "Prove a domain" opening the add surface with a labelled Domain
 * field, the whole proof flow (Continue, the TXT record with Copy, Verify now
 * with its result, Close and verify later) in that surface, and "Prove
 * <typed text>" when a search for a domain finds nothing.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import type { ReactNode } from 'react'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), del: vi.fn() }))
vi.mock('@/lib/api/client', () => api)
const perms = vi.hoisted(() => ({ write: true }))
vi.mock('@/lib/permissions', async (orig) => {
  const actual = await orig<typeof import('@/lib/permissions')>()
  return {
    ...actual,
    usePermissions: () => ({
      can: (p: string) =>
        p === actual.Permission.ScopeWrite || p === actual.Permission.ScopeDelete
          ? perms.write
          : true,
    }),
  }
})
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useTenantModules: () => ({ moduleIds: ['attack_surface'], isLoading: false }),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() } }))

const { EASMDomainProofPanel } = await import('../easm-domain-proof')

const wrap = (ui: ReactNode) =>
  render(<SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{ui}</SWRConfig>)

const sso = { id: 'd0', domain: 'sso.example.com', status: 'verified', managed: true }
const pending = {
  id: 'd2',
  domain: 'example.org',
  status: 'pending',
  instructions: { host: '_openctem-challenge.example.org', value: 'openctem-verify=abc' },
}

beforeEach(() => {
  api.get.mockReset().mockResolvedValue({ data: [sso] })
  api.post.mockReset()
  api.del.mockReset()
  perms.write = true
})

describe('EASMDomainProofPanel', () => {
  it('has one text field on the page: the list search', async () => {
    wrap(<EASMDomainProofPanel />)
    await screen.findByText('sso.example.com')
    // No add field: the search is the page's one text field.
    expect(screen.queryAllByRole('textbox')).toHaveLength(0)
    expect(screen.getAllByRole('searchbox')).toHaveLength(1)
    expect(screen.getByRole('searchbox')).toHaveAccessibleName('Search proved domains')
    expect(screen.getByRole('button', { name: 'Prove a domain' })).toBeInTheDocument()
  })

  it('proves a domain in the add surface: label, record, verify', async () => {
    api.post
      .mockResolvedValueOnce({
        id: 'd1',
        domain: 'example.net',
        status: 'pending',
        instructions: { host: '_openctem-challenge.example.net', value: 'openctem-verify=xyz' },
      })
      .mockResolvedValueOnce({
        id: 'd1',
        domain: 'example.net',
        status: 'pending',
        instructions: { host: '_openctem-challenge.example.net', value: 'openctem-verify=xyz' },
      })
      .mockResolvedValueOnce({ id: 'd1', domain: 'example.net', status: 'verified' })
    wrap(<EASMDomainProofPanel />)
    await screen.findByText('sso.example.com')
    await userEvent.click(screen.getByRole('button', { name: 'Prove a domain' }))
    const surface = await screen.findByRole('dialog')

    // A plain mistake is said under the field; nothing is sent.
    await userEvent.type(within(surface).getByLabelText(/^Domain/), 'not a domain')
    await userEvent.click(within(surface).getByRole('button', { name: 'Continue' }))
    expect(
      await within(surface).findByText(/Enter a domain name such as example.com/)
    ).toBeInTheDocument()
    expect(api.post).not.toHaveBeenCalled()

    await userEvent.clear(within(surface).getByLabelText(/^Domain/))
    await userEvent.type(within(surface).getByLabelText(/^Domain/), 'https://Example.NET/login')
    await userEvent.click(within(surface).getByRole('button', { name: 'Continue' }))
    expect(api.post).toHaveBeenCalledWith('/api/v1/easm/verified-domains', {
      domain: 'example.net',
    })
    expect(await within(surface).findByText('_openctem-challenge.example.net')).toBeInTheDocument()
    expect(within(surface).getByText('openctem-verify=xyz')).toBeInTheDocument()
    expect(within(surface).getByRole('button', { name: 'Copy Record name' })).toBeInTheDocument()
    expect(
      within(surface).getByRole('button', { name: 'Close and verify later' })
    ).toBeInTheDocument()

    await userEvent.click(within(surface).getByRole('button', { name: 'Verify now' }))
    expect(api.post).toHaveBeenLastCalledWith('/api/v1/easm/verified-domains/d1/verify', {})
    expect(await within(surface).findByText(/The record was not found yet/)).toBeInTheDocument()

    await userEvent.click(within(surface).getByRole('button', { name: 'Verify now' }))
    expect(await within(surface).findByText(/^Proved\./)).toBeInTheDocument()
    await userEvent.click(within(surface).getByRole('button', { name: 'Done' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })

  it('opens a domain the organization already has at its record, without a second add', async () => {
    api.get.mockResolvedValue({ data: [sso, pending] })
    wrap(<EASMDomainProofPanel />)
    await screen.findByText('example.org')
    await userEvent.click(screen.getByRole('button', { name: 'Prove a domain' }))
    const surface = await screen.findByRole('dialog')
    await userEvent.type(within(surface).getByLabelText(/^Domain/), 'example.org')
    await userEvent.click(within(surface).getByRole('button', { name: 'Continue' }))
    expect(await within(surface).findByText('_openctem-challenge.example.org')).toBeInTheDocument()
    expect(api.post).not.toHaveBeenCalled()
  })

  it('offers "Prove <text>" when a searched domain is not in the list, prefilled', async () => {
    wrap(<EASMDomainProofPanel />)
    await screen.findByText('sso.example.com')
    await userEvent.type(
      screen.getByRole('searchbox', { name: 'Search proved domains' }),
      'shop.example.io'
    )
    await userEvent.click(await screen.findByRole('button', { name: 'Prove shop.example.io' }))
    const surface = await screen.findByRole('dialog')
    expect(within(surface).getByLabelText(/^Domain/)).toHaveValue('shop.example.io')
  })

  it('offers no shortcut for a search that is not a domain', async () => {
    wrap(<EASMDomainProofPanel />)
    await screen.findByText('sso.example.com')
    await userEvent.type(screen.getByRole('searchbox', { name: 'Search proved domains' }), 'zzz')
    await waitFor(() => expect(screen.queryByText('sso.example.com')).toBeNull())
    expect(screen.queryByRole('button', { name: 'Prove zzz' })).toBeNull()
  })

  it('offers no add without scope:write', async () => {
    perms.write = false
    wrap(<EASMDomainProofPanel />)
    await screen.findByText('sso.example.com')
    await userEvent.type(
      screen.getByRole('searchbox', { name: 'Search proved domains' }),
      'shop.example.io'
    )
    expect(screen.queryByRole('button', { name: /Prove/ })).toBeNull()
  })
})
