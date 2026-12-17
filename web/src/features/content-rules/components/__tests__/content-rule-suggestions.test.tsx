/**
 * A new detection rule may start from a suggestion (an internal host name
 * rule): Use fills the whole form, nothing is saved until Save, and editing
 * a rule reads no suggestions.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const api = vi.hoisted(() => ({ get: vi.fn(), create: vi.fn() }))
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  get: api.get,
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('../../api/use-content-rules', () => ({
  createContentRule: api.create,
  updateContentRule: vi.fn(),
  testContentRule: vi.fn(),
  invalidateContentRules: vi.fn(),
}))
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const { ContentRuleDialog } = await import('../content-rule-dialog')

const PATTERN = '(?i)\\b[a-z0-9-]+(?:\\.[a-z0-9-]+)*\\.(?:corp\\.example\\.com)\\b'
const RULE = {
  id: 'internal-host-corp-example-com',
  name: 'Internal host names under corp.example.com',
  matchers: [
    { location: 'body', keywords: ['.corp.example.com'], pattern: PATTERN },
    { location: 'script', keywords: ['.corp.example.com'], pattern: PATTERN },
  ],
  secret: { category: 'internal_host', severity: 'low' },
}

beforeEach(() => {
  api.get.mockReset()
  api.create.mockReset()
  api.create.mockResolvedValue({})
  api.get.mockResolvedValue({
    kind: 'content-rule',
    suggestions: [
      {
        id: 'data.internalHost.corp.example.com',
        source: 'data',
        tighten: true,
        text: 'contentRule.internalHost',
        params: { domain: 'corp.example.com', count: '30' },
        rule: { kind: 'secret-rules', rule: RULE },
      },
    ],
  })
})

describe('ContentRuleDialog suggestions', () => {
  it('Use fills the rule; Save sends it', async () => {
    const user = userEvent.setup()
    render(<ContentRuleDialog open onOpenChange={() => {}} rule={null} />)
    expect(api.get).toHaveBeenCalledWith('/api/v1/rule-suggestions/content-rule')
    await user.click(
      await screen.findByRole('button', {
        name: /^Use: Tighten: Flag pages that show host names under corp\.example\.com/,
      })
    )
    expect(screen.getByLabelText('Rule ID')).toHaveValue('internal-host-corp-example-com')
    expect(api.create).not.toHaveBeenCalled()
    await user.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(api.create).toHaveBeenCalledTimes(1))
    expect(api.create.mock.calls[0][0]).toMatchObject({
      kind: 'secret-rules',
      rule: { id: 'internal-host-corp-example-com', secret: { category: 'internal_host' } },
    })
  })

  it('editing a rule reads no suggestions', () => {
    render(
      <ContentRuleDialog
        open
        onOpenChange={() => {}}
        rule={{ id: 'r1', kind: 'secret-rules', rule: RULE } as never}
      />
    )
    expect(api.get).not.toHaveBeenCalled()
  })
})
