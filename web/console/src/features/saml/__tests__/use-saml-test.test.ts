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

/** The popup's form page as the browser has it once loaded. */
function formPage(appOrigin = 'https://app.example.com'): Document {
  const doc = document.implementation.createHTMLDocument('')
  doc.body.innerHTML = `<form method="post" data-app-origin="${appOrigin}"><input type="hidden" name="token"></form>`
  Object.defineProperty(doc, 'readyState', { value: 'complete' })
  return doc
}

describe('useSamlSignInTest', () => {
  const popup = {
    closed: false,
    close: vi.fn(),
    opener: null as unknown,
    location: { pathname: '' },
    document: formPage(),
  }
  beforeEach(() => {
    vi.useFakeTimers()
    popup.close = vi.fn()
    popup.opener = window
    popup.closed = false
    popup.location = { pathname: '/saml-test-window' }
    popup.document = formPage()
    vi.stubGlobal('open', vi.fn().mockReturnValue(popup))
    api.startSamlTest.mockResolvedValue({
      test_id: 't1',
      url: 'https://app.example.com/api/v1/auth/saml/x/test',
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
      return {
        test_id: 't1',
        url: 'https://app.example.com/api/v1/auth/saml/x/test',
        token: 'tok',
        expires_at: '',
      }
    })
    api.getSamlTest.mockResolvedValue({ test_id: 't1', status: 'pending' })
    const { result } = renderHook(() => useSamlSignInTest('o1'))
    await act(async () => {
      await result.current.start(draft)
    })
    expect(window.open).toHaveBeenCalledWith(
      '/saml-test-window',
      expect.any(String),
      expect.any(String)
    )
    expect(openerAtStart).toBeNull()
    expect(popup.opener).toBeNull()
  })

  it('posts the token from the form page in the popup, never in an address', async () => {
    api.getSamlTest.mockResolvedValue({ test_id: 't1', status: 'pending' })
    const { result } = renderHook(() => useSamlSignInTest('o1'))
    await act(async () => {
      await result.current.start(draft)
    })
    expect(HTMLFormElement.prototype.submit).toHaveBeenCalledTimes(1)
    const form = popup.document.querySelector('form')!
    expect(form.method).toBe('post')
    expect(form.action).toBe('https://app.example.com/api/v1/auth/saml/x/test')
    expect(form.querySelector<HTMLInputElement>('input[name="token"]')!.value).toBe('tok')
    expect(document.querySelector('form')).toBeNull()
    expect(String(vi.mocked(window.open).mock.calls[0]?.[0])).not.toContain('tok')
  })

  it('waits for the form page to load before it posts', async () => {
    api.getSamlTest.mockResolvedValue({ test_id: 't1', status: 'pending' })
    popup.location = { pathname: 'blank' }
    const { result } = renderHook(() => useSamlSignInTest('o1'))
    let started: Promise<unknown> = Promise.resolve()
    await act(async () => {
      started = result.current.start(draft)
      await vi.advanceTimersByTimeAsync(200)
    })
    expect(HTMLFormElement.prototype.submit).not.toHaveBeenCalled()
    popup.location = { pathname: '/saml-test-window' }
    await act(async () => {
      await vi.advanceTimersByTimeAsync(100)
      await started
    })
    expect(HTMLFormElement.prototype.submit).toHaveBeenCalledTimes(1)
  })

  it('says so when the popup is closed before the form page loads', async () => {
    popup.location = { pathname: 'blank' }
    popup.closed = true
    const { result } = renderHook(() => useSamlSignInTest('o1'))
    await act(async () => {
      await expect(result.current.start(draft)).rejects.toThrow('did not open')
    })
    expect(HTMLFormElement.prototype.submit).not.toHaveBeenCalled()
    expect(result.current.phase).toBe('idle')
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
      expect(await result.current.start(draft)).toBe('app_url')
    })
    expect(HTMLFormElement.prototype.submit).not.toHaveBeenCalled()
    expect(popup.close).toHaveBeenCalled()
    expect(result.current.phase).toBe('idle')
  })

  it.each([
    ['another origin', 'https://evil.example.com/api/v1/auth/saml/x/test'],
    ['another port', 'https://app.example.com:8443/api/v1/auth/saml/x/test'],
  ])('posts nowhere when the answer names %s than the configured app', async (_name, url) => {
    api.startSamlTest.mockResolvedValue({ test_id: 't1', url, token: 'tok', expires_at: '' })
    const { result } = renderHook(() => useSamlSignInTest('o1'))
    let outcome = ''
    await act(async () => {
      outcome = await result.current.start(draft)
    })
    expect(outcome).toBe('app_url')
    expect(HTMLFormElement.prototype.submit).not.toHaveBeenCalled()
    expect(popup.close).toHaveBeenCalled()
    expect(result.current.phase).toBe('idle')
  })

  it('posts nowhere when the console server has no app address', async () => {
    popup.document = formPage('')
    const { result } = renderHook(() => useSamlSignInTest('o1'))
    let outcome = ''
    await act(async () => {
      outcome = await result.current.start(draft)
    })
    expect(outcome).toBe('app_url')
    expect(HTMLFormElement.prototype.submit).not.toHaveBeenCalled()
  })

  it('refuses another path on the app', async () => {
    api.startSamlTest.mockResolvedValue({
      test_id: 't1',
      url: 'https://app.example.com/api/v1/auth/logout',
      token: 'tok',
      expires_at: '',
    })
    const { result } = renderHook(() => useSamlSignInTest('o1'))
    await act(async () => {
      await expect(result.current.start(draft)).rejects.toThrow('unexpected test address')
    })
    expect(HTMLFormElement.prototype.submit).not.toHaveBeenCalled()
  })

  it('says that an http sign-in address cannot be tested from an https app', async () => {
    const { result } = renderHook(() => useSamlSignInTest('o1'))
    let outcome = ''
    await act(async () => {
      outcome = await result.current.start({ ...draft, idp_sso_url: 'http://idp.example.com/sso' })
    })
    expect(outcome).toBe('idp_http')
    expect(HTMLFormElement.prototype.submit).not.toHaveBeenCalled()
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
