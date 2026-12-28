import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { takeSessionFlash } from '@/lib/session-navigation'
import {
  installDeploymentSkewGuard,
  isActionNotFound,
  isOldTabError,
  keepAcrossReload,
  loadPart,
  recoverFromError,
  resetDeploymentSkewForTest,
  type SkewDeps,
} from '../deployment-skew'
import {
  nextMissingFileError,
  nextUnknownActionAnswer,
  nextUnknownActionError,
} from '@/test/next-old-tab'

function memStore() {
  const m = new Map<string, string>()
  return {
    getItem: (k: string) => m.get(k) ?? null,
    setItem: (k: string, v: string) => void m.set(k, v),
  }
}

function setup(over: Partial<SkewDeps> = {}) {
  const deps = {
    storage: memStore(),
    reload: vi.fn(),
    announce: vi.fn(),
    tell: vi.fn(),
    delay: (fn: () => void) => fn(),
    reachable: async () => true,
    unsaved: () => false,
    version: 'v1.0.0',
    loadedByReload: () => false,
    ...over,
  }
  return deps
}

const settled = (p: Promise<unknown>) =>
  Promise.race([
    p.then(
      () => 'resolved',
      () => 'rejected'
    ),
    new Promise((r) => setTimeout(() => r('waiting'), 20)),
  ])

const missing = () => nextMissingFileError('/_next/static/chunks/a.js')
const missingStyle = () => nextMissingFileError('/_next/static/chunks/a.css')

describe('a tab left open during an upgrade', () => {
  const originalFetch = window.fetch
  let restore = () => {}

  beforeEach(() => resetDeploymentSkewForTest())
  afterEach(() => {
    restore()
    window.fetch = originalFetch
    vi.restoreAllMocks()
  })

  /** Installs the guard over a server that no longer knows the tab's actions. */
  async function callOldAction(deps: SkewDeps) {
    vi.spyOn(console, 'warn').mockImplementation(() => {})
    const answer = await nextUnknownActionAnswer()
    window.fetch = vi.fn(async () => answer.clone()) as unknown as typeof fetch
    restore = installDeploymentSkewGuard(deps)
    return settled(window.fetch('/login', { method: 'POST' }))
  }

  it('recognises the answer and the errors of the installed Next', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {})
    const answer = await nextUnknownActionAnswer()
    expect(answer.status).toBeGreaterThanOrEqual(400)
    expect(isActionNotFound(answer)).toBe(true)
    expect(isOldTabError(nextUnknownActionError())).toBe(true)
    expect(isOldTabError(missing())).toBe(true)
    expect(isOldTabError(missingStyle())).toBe(true)
  })

  it('leaves ordinary answers and errors alone', () => {
    expect(isActionNotFound(new Response('', { status: 404 }))).toBe(false)
    expect(isActionNotFound(new Response('', { status: 409 }))).toBe(false)
    expect(
      isActionNotFound(
        new Response('', { status: 200, headers: { 'x-nextjs-action-not-found': '1' } })
      )
    ).toBe(false)
    expect(isOldTabError(new TypeError('x is undefined'))).toBe(false)
    expect(isOldTabError(null)).toBe(false)
  })

  it('reloads once when nothing was typed, and the caller sees no error meanwhile', async () => {
    const deps = setup()
    expect(await callOldAction(deps)).toBe('waiting')
    expect(await settled(window.fetch('/login', { method: 'POST' }))).toBe('waiting')
    expect(deps.reload).toHaveBeenCalledTimes(1)
    expect(deps.announce).toHaveBeenCalledTimes(1)
    expect(deps.tell).not.toHaveBeenCalled()
  })

  it('names the refused action on the page after the reload, and claims nothing for a file', async () => {
    window.sessionStorage.clear()
    await callOldAction(setup({ announce: undefined }))
    expect(takeSessionFlash()?.description).toBe(
      'Your last action was not carried out. Do it again.'
    )
    resetDeploymentSkewForTest()
    await settled(loadPart(() => Promise.reject(missing()), setup({ announce: undefined })))
    expect(takeSessionFlash()).toBeNull()
  })

  it('never reloads over typed text; it says the action was not carried out', async () => {
    const deps = setup({ unsaved: () => true })
    expect(await callOldAction(deps)).toBe('waiting')
    expect(deps.reload).not.toHaveBeenCalled()
    expect(deps.tell).toHaveBeenCalledWith('action')
  })

  it('does not reload the same version twice; the caller gets the answer', async () => {
    const storage = memStore()
    await callOldAction(setup({ storage }))
    restore()
    resetDeploymentSkewForTest() // the page after the reload
    const again = setup({ storage })
    expect(await callOldAction(again)).toBe('resolved')
    expect(again.reload).not.toHaveBeenCalled()
    restore()
    resetDeploymentSkewForTest() // the next upgrade
    const next = setup({ storage, version: 'v1.1.0' })
    await callOldAction(next)
    expect(next.reload).toHaveBeenCalledTimes(1)
  })

  it.each([
    ['missing', null],
    [
      'refusing',
      {
        getItem: () => {
          throw new Error('blocked')
        },
        setItem: () => {
          throw new Error('blocked')
        },
      },
    ],
  ])('makes no loop with session storage %s', async (_name, storage) => {
    const first = setup({ storage })
    await callOldAction(first)
    expect(first.reload).toHaveBeenCalledTimes(1)
    restore()
    resetDeploymentSkewForTest()
    const second = setup({ storage, loadedByReload: () => true })
    expect(await callOldAction(second)).toBe('resolved')
    expect(second.reload).not.toHaveBeenCalled()
  })

  it('a page that keeps its own input reloads at once, without a second notice', async () => {
    const keep = vi.fn()
    const release = keepAcrossReload(keep)
    const deps = setup({ unsaved: () => true })
    await callOldAction(deps)
    expect(keep).toHaveBeenCalledTimes(1)
    expect(deps.reload).toHaveBeenCalledTimes(1)
    expect(deps.announce).not.toHaveBeenCalled()
    release()
  })

  it('a missing file reloads a page without input', async () => {
    const deps = setup()
    expect(await settled(loadPart(() => Promise.reject(missing()), deps))).toBe('waiting')
    expect(deps.reload).toHaveBeenCalledTimes(1)
  })

  it('a missing file keeps typed text and claims nothing about saving', async () => {
    const deps = setup({ unsaved: () => true })
    expect(await settled(loadPart(() => Promise.reject(missing()), deps))).toBe('waiting')
    expect(deps.reload).not.toHaveBeenCalled()
    expect(deps.tell).toHaveBeenCalledWith('file')
  })

  it('without a connection nothing reloads, and typed text still stays', async () => {
    const clean = setup({ reachable: async () => false })
    expect(await settled(loadPart(() => Promise.reject(missing()), clean))).toBe('waiting')
    expect(clean.reload).not.toHaveBeenCalled()
    expect(clean.tell).toHaveBeenCalledWith('connection')
    const typed = setup({ reachable: async () => false, unsaved: () => true })
    expect(await settled(loadPart(() => Promise.reject(missing()), typed))).toBe('waiting')
    expect(typed.reload).not.toHaveBeenCalled()
    expect(typed.tell).toHaveBeenCalledWith('connection')
  })

  it('a file missing again after the reload stays inside its part', async () => {
    const storage = memStore()
    await settled(loadPart(() => Promise.reject(missing()), setup({ storage })))
    resetDeploymentSkewForTest()
    const again = setup({ storage })
    expect(await settled(loadPart(() => Promise.reject(missing()), again))).toBe('waiting')
    expect(again.reload).not.toHaveBeenCalled()
    expect(again.tell).toHaveBeenCalledWith('again')
  })

  it('passes a loaded part and an ordinary failure through', async () => {
    const deps = setup()
    await expect(loadPart(async () => 'part', deps)).resolves.toBe('part')
    await expect(loadPart(() => Promise.reject(new Error('bug')), deps)).rejects.toThrow('bug')
    expect(deps.reload).not.toHaveBeenCalled()
  })

  it('an error page recovers from these errors and from no other', async () => {
    const deps = setup()
    expect(await recoverFromError(new Error('bug'), deps)).toBe(false)
    expect(deps.reload).not.toHaveBeenCalled()
    expect(await recoverFromError(nextUnknownActionError(), deps)).toBe(true)
    expect(deps.reload).toHaveBeenCalledTimes(1)
  })
})
