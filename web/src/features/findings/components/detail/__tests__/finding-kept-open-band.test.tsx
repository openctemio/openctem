import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { FindingKeptOpenBand } from '../finding-kept-open-band'

let kept: unknown
let perms: string[] = []
const mutate = vi.fn()
const end = vi.fn()

vi.mock('@/context/i18n-provider', () => ({
  useTranslation: () => ({
    t: (_k: string, fallback?: string, vars?: Record<string, string>) =>
      (fallback ?? _k).replace(/\{(\w+)\}/g, (_m, v) => vars?.[v] ?? ''),
    locale: 'en',
  }),
}))
vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({ hasPermission: (p: string) => perms.includes(p) }),
}))
vi.mock('@/lib/permissions', () => ({ Permission: { FindingsVerify: 'findings:verify' } }))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('../../../api/use-findings-api', () => ({
  useKeptOpen: () => ({ data: { kept_open: kept }, mutate }),
  endKeptOpen: (...args: unknown[]) => end(...args),
}))

const choice = {
  by_name: 'Lan',
  at: new Date().toISOString(),
  reason: 'scan_not_trustworthy',
  note: 'The build skipped this folder.',
}

beforeEach(() => {
  kept = null
  perms = []
  mutate.mockReset()
  end.mockReset()
})

describe('FindingKeptOpenBand', () => {
  it('shows nothing when nobody keeps the finding open', () => {
    const { container } = render(<FindingKeptOpenBand findingId="f1" />)
    expect(container).toBeEmptyDOMElement()
  })

  it('says who kept it open and why, without the button for a reader', () => {
    kept = choice
    render(<FindingKeptOpenBand findingId="f1" />)
    expect(screen.getByText('Kept open by Lan')).toBeInTheDocument()
    expect(screen.getByText(/The scan cannot be trusted/)).toBeInTheDocument()
    expect(screen.getByText('The build skipped this folder.')).toBeInTheDocument()
    expect(screen.getByText(/a requested retest passes or someone closes it/)).toBeInTheDocument()
    expect(screen.queryByRole('button')).not.toBeInTheDocument()
  })

  it('takes the choice back after a confirmation', async () => {
    kept = choice
    perms = ['findings:verify']
    end.mockResolvedValue(undefined)
    const onEnded = vi.fn()
    render(<FindingKeptOpenBand findingId="f1" onEnded={onEnded} />)
    fireEvent.click(screen.getByRole('button', { name: 'Stop keeping open' }))
    expect(end).not.toHaveBeenCalled()
    await screen.findByText('Stop keeping this finding open?')
    const buttons = screen.getAllByRole('button', { name: 'Stop keeping open' })
    fireEvent.click(buttons[buttons.length - 1])
    await waitFor(() => expect(end).toHaveBeenCalledWith('f1'))
    await waitFor(() => expect(onEnded).toHaveBeenCalled())
    expect(mutate).toHaveBeenCalled()
  })
})
