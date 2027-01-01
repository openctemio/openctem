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

  describe('with a wide right', () => {
    const wide: McpPolicy = {
      ...policy,
      available_scopes: [
        { scope: 'mcp:findings.read', title: '', write: false },
        { scope: 'mcp:assets.read', title: '', write: false },
        { scope: 'mcp:read', title: '', write: false },
        { scope: 'mcp:findings.comment', title: '', write: true },
        { scope: 'mcp:findings.propose', title: '', write: true },
        { scope: 'mcp:pentest.draft', title: '', write: true },
        { scope: 'mcp:work', title: '', write: true },
        { scope: 'mcp:findings.work', title: '', write: true },
        { scope: 'mcp:write', title: '', write: true },
        { scope: 'mcp:work.take', title: 'Take work you give it and report back', write: true },
      ],
    }
    const show = (scopes: string[], locale = 'en') =>
      render(
        <I18nProvider locale={locale}>
          <McpPolicyCard policy={{ ...wide, scopes }} canEdit />
        </I18nProvider>
      )
    const box = (name: RegExp) => screen.getByRole('checkbox', { name })
    const saved = async () => {
      fireEvent.click(screen.getByRole('button', { name: /Save changes/ }))
      await waitFor(() => expect(patch).toHaveBeenCalled())
      return (patch.mock.calls[0][1] as { scopes: string[] }).scopes
    }
    const locked = (el: HTMLElement, reason: RegExp) => {
      expect(el).toBeChecked()
      expect(el).toBeDisabled()
      expect(el).toHaveAccessibleDescription(reason)
    }

    it('shows the narrow reading boxes ticked and locked, and gives their own state back', async () => {
      show(['mcp:assets.read', 'mcp:read'])
      const reason = /“Read what you may read yourself” already includes the locked choices/
      locked(box(/^Read findings/), reason)
      locked(box(/^Read assets/), reason)
      expect(screen.getAllByText(reason)).toHaveLength(1)
      expect(box(/^Read what you may/)).toBeEnabled()

      fireEvent.click(box(/^Read what you may/))
      expect(screen.queryByText(reason)).toBeNull()
      expect(box(/^Read findings/)).toBeEnabled()
      expect(box(/^Read findings/)).not.toBeChecked()
      expect(box(/^Read assets/)).toBeChecked()
      expect(await saved()).toEqual(['mcp:assets.read'])
    })

    it('does the same for changes, and leaves taking work alone', async () => {
      show(['mcp:findings.read', 'mcp:findings.propose', 'mcp:write'])
      const reason = /“Make changes you may make yourself” already includes the locked choices/
      for (const name of [
        /^Add comments/,
        /^Propose/,
        /^Save pentest/,
        /^Comment, report/,
        /^Work on findings/,
      ])
        locked(box(name), reason)
      expect(box(/^Give work/)).toBeEnabled()
      expect(box(/^Give work/)).not.toBeChecked()
      // A wide right to change says nothing about reading.
      expect(box(/^Read assets/)).toBeEnabled()

      fireEvent.click(box(/^Make changes/))
      expect(box(/^Add comments/)).not.toBeChecked()
      expect(box(/^Propose/)).toBeChecked()
      expect(box(/^Save pentest/)).not.toBeChecked()
      expect(await saved()).toEqual(['mcp:findings.propose', 'mcp:findings.read'])
    })

    it('everyday work includes comments and requests, not pentest drafts', () => {
      show(['mcp:findings.read', 'mcp:work'])
      const reason = /“Comment, report fixes, send requests” already includes the locked choices/
      locked(box(/^Add comments/), reason)
      locked(box(/^Propose/), reason)
      for (const name of [/^Save pentest/, /^Work on findings/]) {
        expect(box(name)).toBeEnabled()
        expect(box(name)).not.toBeChecked()
      }
    })

    it.each([
      ['a list from before the wide rights', ['mcp:findings.comment', 'mcp:findings.read']],
      ['a list with both wide rights', ['mcp:assets.read', 'mcp:read', 'mcp:write']],
      ['no list, which means every right', []],
    ])('saving something else leaves the rights as they were: %s', async (_, scopes) => {
      show(scopes)
      fireEvent.click(screen.getByRole('switch', { name: 'API keys on the MCP server' }))
      expect(screen.getByText('1 unsaved change')).toBeInTheDocument()
      expect(await saved()).toEqual(scopes)
      expect(screen.queryByText('Give AI assistants more access?')).toBeNull()
    })

    it('gives the reason in Vietnamese', () => {
      show(['mcp:read'], 'vi')
      expect(
        screen.getByText(/“Đọc những gì chính bạn được đọc” đã gồm các mục bị khóa/)
      ).toBeInTheDocument()
    })

    it('names every right in Vietnamese, taking work included', () => {
      show([], 'vi')
      expect(screen.getByText('Giao việc cho ứng dụng AI của mình')).toBeInTheDocument()
      expect(screen.queryByText(/Give work|Take work/)).toBeNull()
    })
  })

  describe('how long connections last', () => {
    // 0 is "not set" and means 90 days.
    const change = (stored: number, typed: string) => {
      render(
        <I18nProvider locale="en">
          <McpPolicyCard
            policy={{ ...policy, refresh_days: stored, effective_refresh_days: stored || 90 }}
            canEdit
          />
        </I18nProvider>
      )
      const days = screen.getByLabelText('Connections last (days)')
      expect(days).toHaveValue(stored || 90)
      fireEvent.change(days, { target: { value: typed } })
      return days
    }
    const save = () => fireEvent.click(screen.getByRole('button', { name: /Save changes/ }))

    it('shortens the unset 90 days to 30 without asking', async () => {
      change(0, '30')
      save()
      await waitFor(() => expect(patch).toHaveBeenCalled())
      expect(screen.queryByText('Give AI assistants more access?')).toBeNull()
      expect((patch.mock.calls[0][1] as { refresh_days: number }).refresh_days).toBe(30)
    })

    it.each([
      ['a longer time', '60', 'Connections last 60 days instead of 30.'],
      ['an emptied field, which means 90', '', 'Connections last 90 days instead of 30.'],
    ])('asks for %s and names the old value', async (_, typed, line) => {
      const days = change(30, typed)
      expect(days).toHaveValue(Number(typed) || 90)
      save()
      expect(await screen.findByText(line)).toBeInTheDocument()
      expect(patch).not.toHaveBeenCalled()
    })

    it('sees no change when 90 is typed where nothing was set', () => {
      change(0, '30')
      fireEvent.change(screen.getByLabelText('Connections last (days)'), {
        target: { value: '90' },
      })
      expect(screen.queryByRole('region', { name: 'Unsaved changes' })).toBeNull()
    })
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
