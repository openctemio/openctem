/**
 * Ready to close and Recently auto-closed: rows show the evidence of the
 * scan, confirm and keep-open send one decision for the chosen proposals
 * (keep open with a reason), the actions follow the caller's permissions,
 * and a wrong automatic close reopens in one click.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import type { ReactNode } from 'react'

import { ReadyToCloseList } from '../components/ready-to-close-list'
import { AutoClosedList } from '../components/auto-closed-list'

const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn(), warning: vi.fn() }))
vi.mock('sonner', () => ({ toast }))
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}
const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn() }))
vi.mock('@/lib/api/client', () => api)
const perms = vi.hoisted(() => ({ allowed: new Set<string>() }))
vi.mock('@/lib/permissions', () => ({
  usePermissions: () => ({ can: (p: string) => perms.allowed.has(p) }),
  Permission: {
    FindingsVerify: 'findings:verify',
    FindingsStatus: 'findings:status',
    FindingsRead: 'findings:read',
  },
}))

// The queue's one status region (the table has its own for refreshes).
const announcer = () => document.querySelector('[data-slot=queue-announcer]')
const wrap = (ui: ReactNode) =>
  render(<SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{ui}</SWRConfig>)
const listProps = {
  page: 1,
  perPage: 20,
  pagination: { pageIndex: 0, pageSize: 20 },
  onPaginationChange: () => {},
}

const proposal = {
  id: 'p1',
  finding_id: 'f1',
  method: 'covered_scan',
  evidence: { tool: 'nuclei', command_id: 'c0ffee00-0000-0000-0000-000000000000', held: true },
  proposed_at: '2026-10-29T10:00:00Z',
  evidence_at: '2026-10-29T10:00:00Z',
  finding_title: 'Exposed admin panel',
  severity: 'critical',
  status: 'confirmed',
  asset_name: 'app.example.com',
  tier: 'critical',
}

beforeEach(() => {
  api.get.mockReset()
  api.post.mockReset()
  toast.success.mockReset()
  toast.warning.mockReset()
  toast.error.mockReset()
  perms.allowed = new Set(['findings:verify', 'findings:status'])
})

describe('ReadyToCloseList', () => {
  it('names the tools that stopped and the one without a run', async () => {
    const idle = {
      ...proposal,
      evidence: {
        reason: 'other_tools_idle',
        stopped_tools: ['grype'],
        idle_tools: [{ tool: 'trivy', last_run: '2026-09-01T10:00:00Z' }],
      },
    }
    api.get.mockResolvedValue({ data: [idle], total: 1, page: 1, per_page: 20, total_pages: 1 })
    wrap(<ReadyToCloseList {...listProps} />)
    await screen.findAllByText('Exposed admin panel')
    expect(
      screen.getAllByText(/^grype no longer sees it; trivy last ran here on .*2026/)
    ).not.toHaveLength(0)
    expect(screen.queryByText('Scan checked the asset')).toBeNull()
  })

  it('shows the evidence and confirms one proposal', async () => {
    api.get.mockResolvedValue({ data: [proposal], total: 1, page: 1, per_page: 20, total_pages: 1 })
    api.post.mockResolvedValue({ applied: ['p1'], skipped: {}, finding_ids: ['f1'] })
    wrap(<ReadyToCloseList {...listProps} />)
    expect(await screen.findAllByText('Exposed admin panel')).not.toHaveLength(0)
    expect(screen.getAllByText('Held for review').length).toBeGreaterThan(0)
    // A critical close waits for a person: the short mark, the whole sentence on hover.
    expect(screen.getAllByText('A person closes').length).toBeGreaterThan(0)
    expect(document.querySelector('[title="Critical: a person closes it"]')).not.toBeNull()
    // Each decision is named with its finding.
    await userEvent.click(
      screen.getAllByRole('button', { name: 'Confirm close Exposed admin panel' })[0]
    )
    const dialog = await screen.findByRole('alertdialog')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Confirm close' }))
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/api/v1/findings/closure/proposals/decide', {
        proposal_ids: ['p1'],
        decision: 'confirm',
      })
    )
    // The toast's sentence is said in the status region too.
    await waitFor(() => expect(toast.success).toHaveBeenCalledWith('Closed 1 finding'))
    expect(announcer()).toHaveTextContent('Closed 1 finding')
  })

  it('confirms the selected rows in one decision and says what was skipped', async () => {
    const second = {
      ...proposal,
      id: 'p2',
      finding_id: 'f2',
      finding_title: 'Old TLS',
      tier: 'standard',
    }
    api.get.mockResolvedValue({
      data: [proposal, second],
      total: 2,
      page: 1,
      per_page: 20,
      total_pages: 1,
    })
    api.post.mockResolvedValue({
      applied: ['p1'],
      skipped: { p2: 'not_eligible' },
      finding_ids: ['f1'],
    })
    wrap(<ReadyToCloseList {...listProps} />)
    await screen.findAllByText('Old TLS')
    await userEvent.click(screen.getAllByRole('checkbox', { name: /Exposed admin panel/ })[0])
    await userEvent.click(screen.getAllByRole('checkbox', { name: /Old TLS/ })[0])
    const bar = await screen.findByRole('toolbar')
    await userEvent.click(within(bar).getByRole('button', { name: 'Confirm close' }))
    const dialog = await screen.findByRole('alertdialog')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Confirm close' }))
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/api/v1/findings/closure/proposals/decide', {
        proposal_ids: ['p1', 'p2'],
        decision: 'confirm',
      })
    )
    await waitFor(() => expect(toast.warning).toHaveBeenCalled())
    expect(announcer()).toHaveTextContent('1 was not changed')
  })

  it('a refused read says no access, without Retry', async () => {
    api.get.mockRejectedValue(Object.assign(new Error('forbidden'), { statusCode: 403 }))
    wrap(<ReadyToCloseList {...listProps} />)
    expect(await screen.findByText(/access/i)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Retry/ })).toBeNull()
    expect(screen.queryByRole('table')).toBeNull()
  })

  it('a failed read offers Retry, with no title row and no caption row under the table', async () => {
    api.get.mockRejectedValue(Object.assign(new Error('boom'), { statusCode: 500 }))
    wrap(<ReadyToCloseList {...listProps} />)
    expect(await screen.findByRole('button', { name: /Retry/ })).toBeInTheDocument()
    expect(document.querySelector('[data-slot=list-title-row]')).toBeNull()
    expect(screen.queryByTestId('closure-caption')).toBeNull()
  })

  it('an empty queue says nothing waits', async () => {
    api.get.mockResolvedValue({ data: [], total: 0, page: 1, per_page: 20, total_pages: 0 })
    wrap(<ReadyToCloseList {...listProps} />)
    expect(await screen.findByText('Nothing waits for review')).toBeInTheDocument()
  })

  it('keeps a proposal open with the chosen reason', async () => {
    api.get.mockResolvedValue({ data: [proposal], total: 1, page: 1, per_page: 20, total_pages: 1 })
    api.post.mockResolvedValue({ applied: ['p1'], skipped: {}, finding_ids: ['f1'] })
    wrap(<ReadyToCloseList {...listProps} />)
    await userEvent.click(
      (await screen.findAllByRole('button', { name: 'Keep open Exposed admin panel' }))[0]
    )
    const dialog = await screen.findByRole('alertdialog')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Keep open' }))
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/api/v1/findings/closure/proposals/decide', {
        proposal_ids: ['p1'],
        decision: 'dismiss',
        reason: 'still_present_manual_check',
        note: undefined,
      })
    )
  })

  it('lists the columns under Display, so a column that gave way can be shown', async () => {
    api.get.mockResolvedValue({ data: [proposal], total: 1, page: 1, per_page: 20, total_pages: 1 })
    wrap(<ReadyToCloseList {...listProps} />)
    await screen.findAllByText('Exposed admin panel')
    await userEvent.click(screen.getByRole('button', { name: 'Display: density and columns' }))
    for (const name of ['Why it can close', 'Tool', 'Scanned', 'Scan']) {
      expect(await screen.findByRole('menuitemcheckbox', { name })).toBeInTheDocument()
    }
  })

  it('offers no decision without findings:verify', async () => {
    perms.allowed = new Set()
    api.get.mockResolvedValue({ data: [proposal], total: 1, page: 1, per_page: 20, total_pages: 1 })
    wrap(<ReadyToCloseList {...listProps} />)
    expect(await screen.findAllByText('Exposed admin panel')).not.toHaveLength(0)
    expect(screen.queryByRole('button', { name: /^Confirm close/ })).toBeNull()
    expect(screen.queryByRole('button', { name: /^Keep open/ })).toBeNull()
    expect(screen.queryByRole('checkbox')).toBeNull()
  })
})

describe('AutoClosedList', () => {
  it('reopens a wrong automatic close', async () => {
    api.get.mockResolvedValue({
      data: [
        {
          finding_id: 'f2',
          finding_title: 'Old TLS',
          severity: 'medium',
          verification: 'covered_scan',
          resolved_at: '2026-10-29T10:00:00Z',
          evidence: { scanner: 'nuclei', scan_id: 'abc' },
        },
      ],
      total: 1,
      page: 1,
      per_page: 20,
      total_pages: 1,
    })
    api.post.mockResolvedValue(undefined)
    wrap(<AutoClosedList {...listProps} />)
    await userEvent.click(
      (await screen.findAllByRole('button', { name: 'Reopen: not fixed Old TLS' }))[0]
    )
    const dialog = await screen.findByRole('alertdialog')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Reopen: not fixed' }))
    await waitFor(() =>
      // POST /findings/{id}/reopen: an optional note, answered with 204 (no body).
      expect(api.post).toHaveBeenCalledWith('/api/v1/findings/f2/reopen', {})
    )
    await waitFor(() =>
      expect(announcer()).toHaveTextContent('Reopened. The finding is open again.')
    )
  })

  it('sends the note a person wrote', async () => {
    api.get.mockResolvedValue({
      data: [
        {
          finding_id: 'f2',
          finding_title: 'Old TLS',
          severity: 'medium',
          verification: 'covered_scan',
          resolved_at: '2026-10-29T10:00:00Z',
          evidence: {},
        },
      ],
      total: 1,
      page: 1,
      per_page: 20,
      total_pages: 1,
    })
    api.post.mockResolvedValue(undefined)
    wrap(<AutoClosedList {...listProps} />)
    await userEvent.click(
      (await screen.findAllByRole('button', { name: 'Reopen: not fixed Old TLS' }))[0]
    )
    const dialog = await screen.findByRole('alertdialog')
    await userEvent.type(within(dialog).getByLabelText('Note (optional)'), ' Still answers ')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Reopen: not fixed' }))
    await waitFor(() =>
      expect(api.post).toHaveBeenCalledWith('/api/v1/findings/f2/reopen', {
        note: 'Still answers',
      })
    )
  })

  it('offers no reopen without findings:status', async () => {
    perms.allowed = new Set(['findings:verify'])
    api.get.mockResolvedValue({
      data: [
        {
          finding_id: 'f2',
          finding_title: 'Old TLS',
          severity: 'medium',
          verification: 'covered_scan',
          resolved_at: '2026-10-29T10:00:00Z',
          evidence: {},
        },
      ],
      total: 1,
      page: 1,
      per_page: 20,
      total_pages: 1,
    })
    wrap(<AutoClosedList {...listProps} />)
    expect(await screen.findAllByText('Old TLS')).not.toHaveLength(0)
    expect(screen.queryByRole('button', { name: /^Reopen/ })).toBeNull()
  })
})
