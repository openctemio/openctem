import { describe, it, expect, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'

const sourcesHook = vi.fn((_config?: unknown, _enabled?: boolean) => ({
  data: undefined,
  isLoading: false,
}))

const create = vi.hoisted(() => vi.fn())

vi.mock('@/context/i18n-provider', () => ({
  useTranslation: () => ({ t: (_k: string, d?: string) => d ?? _k }),
}))
vi.mock('@/features/assets/hooks/use-assets', () => ({
  useAssets: () => ({ assets: [], isLoading: false }),
}))
vi.mock('../../api/use-findings-api', () => ({
  useCreateFindingApi: () => ({ trigger: create, isMutating: false }),
  invalidateFindingsCache: vi.fn(),
}))
vi.mock('@/features/config/api', () => ({
  useFindingSourcesApi: (c?: unknown, e?: boolean) => sourcesHook(c, e),
  groupFindingSourcesByCategory: () => new Map(),
}))

import { CreateFindingDialog, manualFindingText } from '../create-finding-dialog'

describe('CreateFindingDialog', () => {
  beforeEach(() => sourcesHook.mockClear())

  it('does not ask for the source catalog while it is closed', () => {
    render(<CreateFindingDialog open={false} onOpenChange={() => {}} />)
    expect(sourcesHook.mock.calls.every(([, enabled]) => enabled === false)).toBe(true)
  })

  it('asks for the source catalog once it opens', () => {
    render(<CreateFindingDialog open onOpenChange={() => {}} />)
    expect(sourcesHook.mock.calls.some(([, enabled]) => enabled === true)).toBe(true)
  })
})

describe('CreateFindingDialog severity', () => {
  it('starts with none, says so, and sends nothing', () => {
    render(<CreateFindingDialog open onOpenChange={() => {}} />)
    const field = screen.getByRole('combobox', { name: /Severity/ })
    expect(field.textContent).toContain('Choose a severity')
    expect(field.textContent).not.toContain('Medium')
    fireEvent.click(screen.getByRole('button', { name: 'Create finding' }))
    expect(screen.getByText('Please choose a severity')).toBeTruthy()
    expect(create).not.toHaveBeenCalled()
  })
})

// UX-237: a finding added by hand keeps its own title and description (they
// were folded into `message` only, so the finding showed no title and search
// missed it); `message` stays within the API's limit, the description keeps all.
describe('manualFindingText', () => {
  it("keeps the title and description as the finding's own fields", () => {
    expect(
      manualFindingText({
        title: '  Open admin panel ',
        description: ' Answers without sign-in. ',
        locationContext: 'Affected URL: https://example.com/admin',
      })
    ).toEqual({
      title: 'Open admin panel',
      description: 'Answers without sign-in.\n\nAffected URL: https://example.com/admin',
      message:
        'Open admin panel\n\nAnswers without sign-in.\n\nAffected URL: https://example.com/admin',
    })
  })

  it('cuts only the message to the API limit', () => {
    const long = 'x'.repeat(5000)
    const out = manualFindingText({ title: 'T', description: long })
    expect(out.message).toHaveLength(2000)
    expect(out.description).toBe(long)
  })
})
