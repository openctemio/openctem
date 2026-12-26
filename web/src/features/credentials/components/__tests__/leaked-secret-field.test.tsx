import { afterEach, describe, it, expect, vi, beforeEach } from 'vitest'
import { act, fireEvent, render, screen } from '@testing-library/react'
import { toast } from 'sonner'
import { ApiClientError } from '@/lib/api/error-handler'
import { LeakedSecretField } from '../leaked-secret-field'
import { mapCredentialToAsset } from '../../lib/mapper'

const mockReveal = vi.fn()
let canReveal = true

vi.mock('../../api/use-credentials-api', () => ({
  revealCredential: (...a: unknown[]) => mockReveal(...a),
}))
vi.mock('@/lib/permissions', () => ({
  Permission: { CredentialsReveal: 'findings:credentials:reveal' },
  useHasPermission: (p: string) => p === 'findings:credentials:reveal' && canReveal,
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() } }))
vi.mock('@/lib/clipboard', () => ({ copyToClipboard: vi.fn(async () => true) }))

const SECRET = 'Sup3r-Secret-Leaked-Passw0rd!'

const eyes = () => screen.queryAllByRole('button', { name: 'Show' })
const press = async (button: HTMLElement) => {
  await act(async () => {
    fireEvent.click(button)
  })
}
const shown = () => screen.queryByDisplayValue(SECRET)

describe('LeakedSecretField', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.useFakeTimers()
    vi.spyOn(document, 'hasFocus').mockReturnValue(true)
    canReveal = true
    mockReveal.mockReset()
    mockReveal.mockResolvedValue({ id: 'c1', secret_value: SECRET })
  })
  afterEach(() => {
    vi.useRealTimers()
    vi.restoreAllMocks()
  })

  it('shows that a value exists, and no eye, without the right', () => {
    canReveal = false
    render(
      <LeakedSecretField
        credentialId="c1"
        hasSecret
        masked="********"
        fingerprint="079f2870"
        hiddenFields={['recovery']}
      />
    )
    expect(screen.getByTestId('leaked-secret-value')).toHaveValue('********')
    expect(screen.getByTestId('leaked-field-recovery')).toHaveValue('********')
    expect(screen.getByText('079f2870')).toBeInTheDocument()
    expect(eyes()).toHaveLength(0)
    expect(mockReveal).not.toHaveBeenCalled()
  })

  it('asks the server only when the eye is pressed, and drops the value on Hide', async () => {
    render(<LeakedSecretField credentialId="c1" hasSecret masked="********" />)
    expect(mockReveal).not.toHaveBeenCalled()
    await press(eyes()[0])
    expect(mockReveal).toHaveBeenCalledTimes(1)
    expect(shown()).toBeInTheDocument()
    await press(screen.getByRole('button', { name: 'Hide' }))
    expect(screen.getByTestId('leaked-secret-value')).toHaveValue('********')
  })

  it('hides by itself after 30 seconds', async () => {
    render(<LeakedSecretField credentialId="c1" hasSecret />)
    await press(eyes()[0])
    act(() => void vi.advanceTimersByTime(29_000))
    expect(shown()).toBeInTheDocument()
    act(() => void vi.advanceTimersByTime(1_500))
    expect(shown()).not.toBeInTheDocument()
  })

  it.each([
    ['the window loses focus', () => fireEvent.blur(window)],
    ['the page is left', () => fireEvent(window, new Event('pagehide'))],
    [
      'the tab is hidden',
      () => {
        vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('hidden')
        fireEvent(document, new Event('visibilitychange'))
      },
    ],
  ])('hides when %s', async (_name, leave) => {
    render(<LeakedSecretField credentialId="c1" hasSecret />)
    await press(eyes()[0])
    expect(shown()).toBeInTheDocument()
    act(() => void leave())
    expect(shown()).not.toBeInTheDocument()
  })

  it('drops an answer that arrives after the reader left', async () => {
    let answer: (v: unknown) => void = () => {}
    mockReveal.mockReturnValueOnce(new Promise((r) => (answer = r)))
    const { rerender } = render(<LeakedSecretField credentialId="c1" hasSecret />)
    await press(eyes()[0])
    rerender(<LeakedSecretField credentialId="c2" hasSecret />)
    await act(async () => answer({ id: 'c1', secret_value: SECRET }))
    expect(shown()).not.toBeInTheDocument()

    mockReveal.mockReturnValueOnce(new Promise((r) => (answer = r)))
    await press(eyes()[0])
    vi.spyOn(document, 'hasFocus').mockReturnValue(false)
    await act(async () => answer({ id: 'c2', secret_value: SECRET }))
    expect(shown()).not.toBeInTheDocument()
  })

  it('never shows one credential’s value on another', async () => {
    const { rerender } = render(<LeakedSecretField credentialId="c1" hasSecret masked="********" />)
    await press(eyes()[0])
    expect(shown()).toBeInTheDocument()
    rerender(<LeakedSecretField credentialId="c2" hasSecret masked="AKIA********" />)
    expect(screen.getByTestId('leaked-secret-value')).toHaveValue('AKIA********')
  })

  it('shows one value at a time, a hidden field by its name', async () => {
    render(<LeakedSecretField credentialId="c1" hasSecret hiddenFields={['recovery']} />)
    await press(eyes()[0])
    expect(shown()).toBeInTheDocument()
    mockReveal.mockResolvedValueOnce({ id: 'c1', field: 'recovery', secret_value: 'code-1' })
    await press(eyes()[0])
    expect(mockReveal).toHaveBeenLastCalledWith('c1', 'recovery')
    expect(screen.getByTestId('leaked-field-recovery')).toHaveValue('code-1')
    expect(shown()).not.toBeInTheDocument()
  })

  it('says that the limit is reached', async () => {
    mockReveal.mockRejectedValueOnce(new ApiClientError('slow down', 'RATE_LIMIT', 429))
    render(<LeakedSecretField credentialId="c1" hasSecret />)
    await press(eyes()[0])
    expect(toast.error).toHaveBeenCalledWith(expect.stringMatching(/Try again in 10 minutes/))
    expect(shown()).not.toBeInTheDocument()
  })

  it('says so when no secret is stored', () => {
    render(<LeakedSecretField credentialId="c1" hasSecret={false} />)
    expect(screen.getByText(/no secret value stored/i)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Show' })).not.toBeInTheDocument()
  })

  it('shows the mask and fingerprint of a value the organization did not keep', () => {
    render(
      <LeakedSecretField credentialId="c1" hasSecret={false} masked="********" fingerprint="9a1b" />
    )
    expect(screen.getByTestId('leaked-secret-value')).toHaveValue('********')
    expect(screen.getByText(/was not kept/i)).toBeInTheDocument()
    expect(screen.getByText('9a1b')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Show' })).not.toBeInTheDocument()
  })
})

describe('mapCredentialToAsset', () => {
  it('carries the mask and fingerprint, never a plaintext', () => {
    const asset = mapCredentialToAsset({
      id: 'c1',
      identifier: 'alice@corp.test',
      credential_type: 'password',
      has_secret: true,
      secret_masked: '********',
      secret_fingerprint: '079f2870',
      source: 'data_breach',
      severity: 'high',
      state: 'active',
    })
    expect(asset.metadata.hasSecret).toBe(true)
    expect(asset.metadata.secretMasked).toBe('********')
    expect(asset.metadata.secretFingerprint).toBe('079f2870')
    expect(JSON.stringify(asset)).not.toContain('secret_value')
  })
})
