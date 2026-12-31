import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { AIUsageCard } from '../ai-usage-card'
import type { AIConfig } from '../../types/ai-triage.types'

let settings: { own_monthly_tokens: number } = { own_monthly_tokens: 0 }
const update = vi.fn()
const mutate = vi.fn()

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('@/features/ai-triage/api/use-ai-settings', async (orig) => ({
  ...(await orig<typeof import('@/features/ai-triage/api/use-ai-settings')>()),
  useAISettings: () => ({ data: settings, isLoading: false, error: undefined, mutate }),
  updateAISettings: (...a: unknown[]) => update(...a),
}))

const config = (over: Partial<AIConfig>): AIConfig => ({
  mode: 'platform',
  provider: 'openai',
  model: 'm',
  isEnabled: true,
  autoTriageEnabled: false,
  monthlyTokenLimit: 0,
  tokensUsedThisMonth: 1200,
  tokenPayer: 'platform',
  ...over,
})

const own = (over: Partial<AIConfig> = {}) =>
  config({ mode: 'byok', tokenPayer: 'organization', ...over })

const stopField = () => screen.getByRole('spinbutton', { name: /stopping point/i })

describe('AIUsageCard', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    settings = { own_monthly_tokens: 0 }
  })

  it('never names the platform administrator for an organization on its own key', () => {
    const { container } = render(<AIUsageCard config={own()} canEdit />)
    expect(screen.getByText(/1,200 tokens used/)).toBeInTheDocument()
    expect(container.textContent).not.toMatch(/platform administrator/i)
    expect(stopField()).toHaveValue(null)
  })

  it('saves an own stopping point, and takes it away when emptied', async () => {
    update.mockImplementation(async (patch: { own_monthly_tokens: number }) => {
      settings = patch
    })
    render(<AIUsageCard config={own()} canEdit />)
    await userEvent.type(stopField(), '500000')
    await userEvent.click(screen.getByRole('button', { name: /^Save/ }))
    await waitFor(() => expect(update).toHaveBeenCalledWith({ own_monthly_tokens: 500000 }))

    await userEvent.clear(stopField())
    await userEvent.click(screen.getByRole('button', { name: /^Save/ }))
    await waitFor(() => expect(update).toHaveBeenLastCalledWith({ own_monthly_tokens: 0 }))
  })

  it('says when its own stopping point is reached', () => {
    settings = { own_monthly_tokens: 1000 }
    const { container } = render(<AIUsageCard config={own({ monthlyTokenLimit: 1000 })} canEdit />)
    expect(screen.getByText(/your organization's stopping point is reached/i)).toBeInTheDocument()
    expect(container.textContent).not.toMatch(/platform administrator/i)
    expect(stopField()).toHaveValue(1000)
  })

  it('is read only without the permission', () => {
    render(<AIUsageCard config={own()} canEdit={false} />)
    expect(stopField()).toBeDisabled()
    expect(screen.queryByRole('button', { name: /^Save/ })).not.toBeInTheDocument()
  })

  it('keeps the platform text on the platform key, with no field', () => {
    render(<AIUsageCard config={config({ monthlyTokenLimit: 2000 })} canEdit />)
    expect(screen.getByText(/set by your platform administrator/)).toBeInTheDocument()
    expect(screen.queryByRole('spinbutton')).not.toBeInTheDocument()
  })
})
