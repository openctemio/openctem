/**
 * The organization's AI policy: the TLP limit is shown and sent back on
 * save, the comment-adding write scope is allowed by default and can be taken away, which applications
 * may connect is not part of this form, and it is translated.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { I18nProvider } from '@/context/i18n-provider'

import type { McpPolicy } from '../api/connections'

const patch = vi.fn()
const policy: McpPolicy = {
  enabled: true,
  any_client: false,
  client_hosts: ['assistant.example'],
  scopes: [],
  api_keys_allowed: true,
  refresh_days: 0,
  effective_refresh_days: 90,
  require_dpop: false,
  device_flow_allowed: true,
  max_tlp: 'green',
  platform_client_hosts: [],
  available_scopes: [
    { scope: 'mcp:findings.read', title: 'Read findings', write: false },
    { scope: 'mcp:pentest.read', title: 'Read pentest campaigns', write: false },
    { scope: 'mcp:findings.comment', title: 'Add comments', write: true },
  ],
}

vi.mock('../api/connections', () => ({
  patchMcpPolicy: (current: unknown, p: unknown) => patch(current, p),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }))

import { McpPolicyCard } from '../components/mcp-policy-card'

const renderCard = (locale = 'en', canEdit = true) =>
  render(
    <I18nProvider locale={locale}>
      <McpPolicyCard policy={policy} canEdit={canEdit} />
    </I18nProvider>
  )

describe('MCP policy card', () => {
  beforeEach(() => patch.mockReset().mockResolvedValue(policy))

  it('has no Save button of its own: the settings save bar shows once something changes', () => {
    renderCard()
    expect(screen.queryByRole('button', { name: /save/i })).toBeNull()
    fireEvent.click(screen.getByRole('switch', { name: 'API keys on the MCP server' }))
    expect(screen.getByRole('region', { name: 'Unsaved changes' })).toBeInTheDocument()
    expect(screen.getByText('1 unsaved change')).toBeInTheDocument()
    // Discard shows the saved policy again and the bar goes away.
    fireEvent.click(screen.getByRole('button', { name: 'Discard' }))
    expect(screen.queryByRole('region', { name: 'Unsaved changes' })).toBeNull()
    expect(screen.getByRole('switch', { name: 'API keys on the MCP server' })).toBeChecked()
  })

  it('shows the TLP limit and sends it on save without touching the applications', async () => {
    renderCard()
    expect(screen.getByText('Highest TLP sent to AI applications')).toBeTruthy()
    expect(screen.getByRole('combobox').textContent).toContain('TLP:GREEN')
    expect(screen.queryByText('Allow unverified applications')).toBeNull()
    // Turning API keys off narrows the policy: it saves without asking.
    fireEvent.click(screen.getByRole('switch', { name: 'API keys on the MCP server' }))
    fireEvent.click(screen.getByRole('button', { name: /Save changes/ }))
    await waitFor(() => expect(patch).toHaveBeenCalled())
    const sent = patch.mock.calls[0][1] as Record<string, unknown>
    expect(sent.max_tlp).toBe('green')
    expect(sent).not.toHaveProperty('any_client')
    expect(sent).not.toHaveProperty('client_hosts')
  })

  it('allows the comment scope by default and stores a narrower choice as listed', async () => {
    renderCard()
    const comment = screen.getByRole('checkbox', {
      name: /^Add comments to findings\s*Changes data/,
    })
    expect(comment).toBeChecked()
    // Taking the write scope away narrows the policy: it saves without asking.
    fireEvent.click(comment)
    fireEvent.click(screen.getByRole('button', { name: /Save changes/ }))
    await waitFor(() => expect(patch).toHaveBeenCalled())
    expect((patch.mock.calls[0][1] as { scopes: string[] }).scopes).toEqual([
      'mcp:findings.read',
      'mcp:pentest.read',
    ])
  })

  it.each([
    ['en', 'Add comments to findings', /each one confirmed by you/],
    ['vi', 'Thêm bình luận vào phát hiện', /mỗi bình luận do bạn xác nhận/],
  ])(
    'does not promise that a comment asks, each connection decides (%s)',
    (locale, text, promise) => {
      renderCard(locale)
      expect(screen.getByText(text)).toBeInTheDocument()
      expect(screen.queryByText(promise)).toBeNull()
    }
  )

  it('asks before giving a write scope back, and stores every scope as the empty list', async () => {
    render(
      <I18nProvider locale="en">
        <McpPolicyCard
          policy={{ ...policy, scopes: ['mcp:findings.read', 'mcp:pentest.read'] }}
          canEdit
        />
      </I18nProvider>
    )
    const comment = screen.getByRole('checkbox', {
      name: /^Add comments to findings\s*Changes data/,
    })
    expect(comment).not.toBeChecked()
    fireEvent.click(comment)
    fireEvent.click(screen.getByRole('button', { name: /Save changes/ }))
    // Adding a write scope widens the policy: it names what changes and asks.
    expect(await screen.findByText('Give AI assistants more access?')).toBeInTheDocument()
    expect(patch).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Save wider policy' }))
    await waitFor(() => expect(patch).toHaveBeenCalled())
    expect((patch.mock.calls[0][1] as { scopes: string[] }).scopes).toEqual([])
  })

  it('needs at least one read scope', () => {
    renderCard()
    for (const name of [/Read findings, vulnerabilities/, /Read pentest campaigns/]) {
      fireEvent.click(screen.getByRole('checkbox', { name }))
    }
    expect(screen.getByRole('alert').textContent).toContain('at least one')
    expect(screen.getByRole('button', { name: /Save changes/ })).toBeDisabled()
  })

  it('is translated', () => {
    renderCard('vi', false)
    expect(screen.getByText('TLP cao nhất được gửi cho ứng dụng AI')).toBeTruthy()
    expect(screen.getByText('Chính sách')).toBeTruthy()
    // Read-only: no save bar, whatever is shown.
    expect(document.querySelector('[data-slot=settings-save-bar]')).toBeNull()
  })

  it('describes every write scope without calling it a comment', () => {
    renderCard()
    expect(screen.getByText(/it never exceeds that member's own rights/)).toBeInTheDocument()
    // Some acts run at once, so the card does not promise a confirmation for all.
    expect(screen.queryByText(/until a person confirms/)).toBeNull()
    expect(screen.queryByText(/each comment waits/)).toBeNull()
  })

  it('says that proof of possession leaves API keys out, and turns them off right there', () => {
    renderCard()
    expect(screen.queryByText('API keys are not covered.')).toBeNull()
    fireEvent.click(screen.getByRole('switch', { name: /Require proof of possession/ }))
    expect(screen.getByText('API keys are not covered.')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Turn off API keys' }))
    expect(screen.getByRole('switch', { name: 'API keys on the MCP server' })).not.toBeChecked()
    expect(screen.queryByText('API keys are not covered.')).toBeNull()
  })
})
