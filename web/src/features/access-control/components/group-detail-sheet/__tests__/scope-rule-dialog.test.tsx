/**
 * Adding a team scope rule starts from suggested rules: Use fills the form
 * (tag, name, ownership) and the person creates the rule; editing a rule
 * shows no suggestions.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const api = vi.hoisted(() => ({ get: vi.fn() }))
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  get: api.get,
}))
vi.mock('@/features/assets/hooks/use-asset-tags', () => ({ useAssetTags: () => ({ tags: [] }) }))
vi.mock('@/features/asset-groups/hooks/use-asset-groups', () => ({
  useAllAssetGroups: () => ({ data: [] }),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: () => true }),
}))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const { ScopeRuleDialog } = await import('../scope-rule-dialog')

beforeEach(() => {
  api.get.mockReset()
  api.get.mockResolvedValue({
    kind: 'group-scope',
    suggestions: [
      {
        id: 'data.tag.payments',
        source: 'data',
        tighten: false,
        text: 'groupScope.teamTag',
        params: { tag: 'payments', count: '5', team: 'Payments' },
        rule: {
          name: 'Assets tagged payments',
          rule_type: 'tag_match',
          match_tags: ['payments'],
          match_logic: 'any',
          ownership_type: 'secondary',
        },
      },
    ],
  })
})

describe('ScopeRuleDialog suggestions', () => {
  it('suggests rules for the team and Use fills the form', async () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined)
    const user = userEvent.setup()
    render(
      <ScopeRuleDialog
        open
        onOpenChange={() => {}}
        groupId="g-1"
        isSubmitting={false}
        onSubmit={onSubmit}
      />
    )
    await user.click(await screen.findByRole('button', { name: /^Use: Assets tagged payments/ }))
    expect(api.get).toHaveBeenCalledWith('/api/v1/rule-suggestions/group-scope?group_id=g-1')
    expect(onSubmit).not.toHaveBeenCalled()
    expect(screen.getByLabelText('Name')).toHaveValue(
      "Assets tagged payments, the team's own name, belong to this team (5 assets)"
    )
    await user.click(screen.getByRole('button', { name: /Create rule/ }))
    expect(onSubmit).toHaveBeenCalledWith(
      expect.objectContaining({
        rule_type: 'tag_match',
        match_tags: ['payments'],
        ownership_type: 'secondary',
      })
    )
  })

  it('editing a rule reads no suggestions', () => {
    render(
      <ScopeRuleDialog
        open
        onOpenChange={() => {}}
        groupId="g-1"
        rule={{
          id: 'r1',
          tenant_id: 't',
          group_id: 'g-1',
          name: 'Prod',
          description: '',
          rule_type: 'tag_match',
          match_tags: ['prod'],
          match_logic: 'any',
          match_asset_group_ids: [],
          ownership_type: 'secondary',
          priority: 0,
          is_active: true,
          created_at: '',
          updated_at: '',
        }}
        isSubmitting={false}
        onSubmit={vi.fn()}
      />
    )
    expect(api.get).not.toHaveBeenCalled()
    expect(screen.queryByTestId('rule-suggestions')).not.toBeInTheDocument()
  })
})
