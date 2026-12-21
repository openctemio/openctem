import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, renderHook } from '@testing-library/react'

const api = vi.hoisted(() => ({ startSamlTest: vi.fn(), getSamlTest: vi.fn() }))
vi.mock('../lib/saml-metadata', () => api)

import { POLL_MS, samlDraftKey, TEST_TIMEOUT_MS, useSamlSignInTest } from '../lib/use-saml-test'

const draft = {
  idp_entity_id: 'e',
  idp_sso_url: 'https://idp.example.com/sso',
  idp_certificate: 'c',
}

describe('useSamlSignInTest', () => {
  const popup = {
    closed: false,
    close: vi.fn(),
    opener: null as unknown,
    document: document.implementation.createHTMLDocument(''),
  }
  beforeEach(() => {
    vi.useFakeTimers()
    popup.close = vi.fn()
    popup.opener = window
    popup.document = document.implementation.createHTMLDocument('')
    vi.stubGlobal('open', vi.fn().mockReturnValue(popup))
    api.startSamlTest.mockResolvedValue({
      test_id: 't1',
      url: 'https://app.example.com/test/x',
      token: 'tok',
      expires_at: '2099-01-01T00:00:00Z',
    })
    vi.spyOn(HTMLFormElement.prototype, 'submit').mockImplementation(() => {})
  })
  afterEach(() => {
    vi.useRealTimers()
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
    vi.clearAllMocks()
  })

  it('the key follows the three draft values, ignoring surrounding spaces', () => {
    expect(samlDraftKey(draft)).toBe(samlDraftKey({ ...draft, idp_certificate: ' c ' }))
    expect(samlDraftKey(draft)).not.toBe(samlDraftKey({ ...draft, idp_entity_id: 'f' }))
  })

  it('cuts the popup off from the console before the test starts', async () => {
    let openerAtStart: unknown = 'unset'
    api.startSamlTest.mockImplementation(async () => {
      openerAtStart = popup.opener
      return { test_id: 't1', url: 'https://app.example.com/test/x', token: 'tok', expires_at: '' }
    })
    api.getSamlTest.mockResolvedValue({ test_id: 't1', status: 'pending' })
    const { result } = renderHook(() => useSamlSignInTest('o1'))
    await act(async () => {
      await result.current.start(draft)
    })
    expect(window.open).toHaveBeenCalledWith('about:blank', expect.any(String), expect.any(String))
    expect(openerAtStart).toBeNull()
    expect(popup.opener).toBeNull()
  })

  it('posts the token from a form in the popup, never in an address', async () => {
    api.getSamlTest.mockResolvedValue({ test_id: 't1', status: 'pending' })
    const { result } = renderHook(() => useSamlSignInTest('o1'))
    await act(async () => {
      await result.current.start(draft)
    })
    expect(HTMLFormElement.prototype.submit).toHaveBeenCalledTimes(1)
    const form = popup.document.querySelector('form')
    expect(form).not.toBeNull()
    expect(form!.method).toBe('post')
    expect(form!.action).toBe('https://app.example.com/test/x')
    expect(form!.target).toBe('_self')
    expect(form!.getAttribute('rel')).toContain('noopener')
    expect(form!.getAttribute('rel')).toContain('noreferrer')
    expect(form!.querySelector<HTMLInputElement>('input[name="token"]')!.value).toBe('tok')
    expect(document.querySelector('form')).toBeNull()
    expect(String(vi.mocked(window.open).mock.calls[0]?.[0])).not.toContain('tok')
  })

  it('reports a blocked popup without calling the API', async () => {
    vi.stubGlobal('open', vi.fn().mockReturnValue(null))
    const { result } = renderHook(() => useSamlSignInTest('o1'))
    let outcome = ''
    await act(async () => {
      outcome = await result.current.start(draft)
    })
    expect(outcome).toBe('popup_blocked')
    expect(api.startSamlTest).not.toHaveBeenCalled()
  })

  it('refuses a test address that is not http(s) and closes the popup', async () => {
    api.startSamlTest.mockResolvedValue({
      test_id: 't1',
      url: 'javascript:alert(1)',
      token: 'tok',
      expires_at: '',
    })
    const { result } = renderHook(() => useSamlSignInTest('o1'))
    await act(async () => {
      await expect(result.current.start(draft)).rejects.toThrow()
    })
    expect(HTMLFormElement.prototype.submit).not.toHaveBeenCalled()
    expect(popup.close).toHaveBeenCalled()
    expect(result.current.phase).toBe('idle')
  })

  it('stops with a timeout after 10 minutes of pending and closes the popup', async () => {
    api.getSamlTest.mockResolvedValue({ test_id: 't1', status: 'pending' })
    const { result } = renderHook(() => useSamlSignInTest('o1'))
    await act(async () => {
      await result.current.start(draft)
    })
    await act(() => vi.advanceTimersByTimeAsync(TEST_TIMEOUT_MS + POLL_MS))
    expect(result.current.phase).toBe('done')
    expect(result.current.result).toMatchObject({ status: 'failed', reason: 'timeout' })
    expect(result.current.passedKey).toBeNull()
    expect(popup.close).toHaveBeenCalled()
  })

  it('gives up after three failed reads', async () => {
    api.getSamlTest.mockRejectedValue(new Error('network'))
    const { result } = renderHook(() => useSamlSignInTest('o1'))
    await act(async () => {
      await result.current.start(draft)
    })
    await act(() => vi.advanceTimersByTimeAsync(POLL_MS * 4))
    expect(api.getSamlTest).toHaveBeenCalledTimes(3)
    expect(result.current.result).toMatchObject({ status: 'failed', reason: 'internal' })
  })

  it('remembers the values that passed', async () => {
    api.getSamlTest.mockResolvedValue({ test_id: 't1', status: 'passed', email: 'a@example.com' })
    const { result } = renderHook(() => useSamlSignInTest('o1'))
    await act(async () => {
      await result.current.start(draft)
    })
    await act(() => vi.advanceTimersByTimeAsync(POLL_MS))
    expect(result.current.passedKey).toBe(samlDraftKey(draft))
  })
})
