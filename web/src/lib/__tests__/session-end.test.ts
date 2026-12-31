/**
 * A session that ends in one tab ends the pages of the other tabs too
 * (src/lib/session-end.ts, wired in src/stores/auth-store.ts): their data goes
 * from the screen and the sign-in page opens. A tab that was asleep looks as
 * soon as it is shown or restored.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('@/features/auth/actions/local-auth-actions', () => ({
  localLogoutAction: vi.fn(() => new Promise(() => {})),
}))

const KEY = 'openctem:session-ended'
const PERSON = { id: 'u1', email: 'ann@example.com', roles: [], permissions: [] }

let replace: ReturnType<typeof vi.fn>
let assign: ReturnType<typeof vi.fn>
let store: typeof import('@/stores/auth-store')
let signOutModule: typeof import('@/lib/sign-out')
let actions: typeof import('@/features/auth/actions/local-auth-actions')
let added: [string, EventListenerOrEventListenerObject][]

/** Loads this tab's page at `path`, signed in as Ann. */
async function openPage(path: string) {
  vi.resetModules()
  vi.stubGlobal('location', {
    ...window.location,
    origin: 'https://console.example.com',
    pathname: path.split('?')[0],
    search: path.includes('?') ? `?${path.split('?')[1]}` : '',
    replace,
    assign,
  })
  store = await import('@/stores/auth-store')
  signOutModule = await import('@/lib/sign-out')
  actions = await import('@/features/auth/actions/local-auth-actions')
  store.useAuthStore.getState().applySession({ expiresAt: Date.now() + 900_000, user: PERSON })
  document.body.innerHTML = '<main>Finding of Ann</main>'
}

/** What another tab leaves in the shared storage when its session ends. */
function endElsewhere(reason?: string, signedOut = !reason) {
  const id = Math.random().toString(36)
  localStorage.setItem(KEY, JSON.stringify({ id, reason, signedOut }))
}
const hear = () => window.dispatchEvent(new StorageEvent('storage', { key: KEY }))
const show = () => document.dispatchEvent(new Event('visibilitychange'))
const restore = () => window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }))

const dataIsVisible = () => document.body.style.display !== 'none'

beforeEach(() => {
  vi.clearAllMocks()
  localStorage.clear()
  sessionStorage.clear()
  document.body.removeAttribute('style')
  replace = vi.fn()
  assign = vi.fn()
  added = []
  // Every page load of a test adds its listeners to the one window of jsdom.
  for (const target of [window, document]) {
    const add = target.addEventListener.bind(target)
    vi.spyOn(target, 'addEventListener').mockImplementation(((
      type: string,
      fn: EventListenerOrEventListenerObject,
      o?: AddEventListenerOptions
    ) => {
      added.push([type, fn])
      add(type, fn, o)
    }) as typeof target.addEventListener)
  }
})
afterEach(() => {
  for (const [type, fn] of added) {
    window.removeEventListener(type, fn)
    window.removeEventListener(type, fn, true)
    document.removeEventListener(type, fn)
  }
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe('a session that ended in another tab', () => {
  it('a sign-out closes this page: no data, no drafts, the sign-in page', async () => {
    await openPage('/findings/1?tab=activity')
    localStorage.setItem('pentest-finding-draft', 'proof of Ann')
    sessionStorage.setItem('assistant', '{"owner":"u1:a","question":"of Ann"}')
    endElsewhere()
    hear()
    expect(dataIsVisible()).toBe(false)
    expect(store.useAuthStore.getState().user).toBeNull()
    expect(localStorage.getItem('pentest-finding-draft')).toBeNull()
    expect(sessionStorage.getItem('assistant')).toBeNull()
    expect(replace).toHaveBeenCalledTimes(1)
    expect(replace).toHaveBeenCalledWith('/login')
    // It ends nothing itself: the next person may be signed in already.
    expect(actions.localLogoutAction).not.toHaveBeenCalled()
  })

  it('an expired session says so and comes back to this page', async () => {
    await openPage('/findings/1')
    endElsewhere('session_expired')
    hear()
    expect(replace).toHaveBeenCalledWith('/login?redirect=%2Ffindings%2F1&reason=session_expired')
  })

  it.each(['session_expired', undefined])(
    'a session that ended by itself (%s) keeps what belongs to this person, for when they are back',
    async (reason) => {
      await openPage('/findings/1')
      const own = {
        'openctem:activity:draft:u1:finding:1': 'comment of Ann',
        'openctem:unsaved-text:knowledge:org-a:u1:doc': '{"text":"of Ann"}',
      }
      for (const [k, v] of Object.entries(own)) localStorage.setItem(k, v)
      sessionStorage.setItem('assistant', '{"owner":"u1:a","question":"of Ann"}')
      localStorage.setItem('pentest-finding-draft', 'names nobody')
      endElsewhere(reason, false)
      hear()
      expect(dataIsVisible()).toBe(false)
      expect(store.useAuthStore.getState().user).toBeNull()
      for (const [k, v] of Object.entries(own)) expect(localStorage.getItem(k)).toBe(v)
      expect(sessionStorage.getItem('assistant')).toContain('of Ann')
      expect(localStorage.getItem('pentest-finding-draft')).toBeNull()
      expect(replace.mock.calls[0][0]).toContain('/login?redirect=%2Ffindings%2F1')
    }
  )

  it('a sign-out drops what belongs to this person too', async () => {
    await openPage('/findings/1')
    localStorage.setItem('openctem:activity:draft:u1:finding:1', 'comment of Ann')
    localStorage.setItem('openctem:unsaved-text:knowledge:org-a:u1:doc', '{"text":"of Ann"}')
    endElsewhere()
    hear()
    expect(Object.keys(localStorage)).toEqual([KEY])
  })

  it('unsaved text does not hold the page back', async () => {
    await openPage('/findings/1')
    endElsewhere()
    hear()
    const guard = vi.fn((e: Event) => e.preventDefault())
    window.addEventListener('beforeunload', guard)
    window.dispatchEvent(new Event('beforeunload', { cancelable: true }))
    expect(guard).not.toHaveBeenCalled()
  })

  it('a tab that was asleep leaves when it is shown', async () => {
    await openPage('/assets')
    endElsewhere()
    show()
    expect(dataIsVisible()).toBe(false)
    expect(replace).toHaveBeenCalledWith('/login')
  })

  it('a page the Back button restored leaves at once', async () => {
    await openPage('/assets')
    endElsewhere()
    restore()
    expect(dataIsVisible()).toBe(false)
    expect(replace).toHaveBeenCalledWith('/login')
  })

  it.each(['/login', '/privacy', '/invitations'])('%s stays, now and later', async (path) => {
    await openPage(path)
    endElsewhere()
    hear()
    show()
    expect(dataIsVisible()).toBe(true)
    expect(replace).not.toHaveBeenCalled()
    // The person signs in here: the old end does not close the new session.
    window.location.pathname = '/findings'
    show()
    expect(replace).not.toHaveBeenCalled()
  })

  it('a page loaded after the end stays', async () => {
    endElsewhere()
    await openPage('/findings')
    show()
    restore()
    expect(replace).not.toHaveBeenCalled()
  })

  it('other entries and unreadable ones do not break the page', async () => {
    await openPage('/findings')
    window.dispatchEvent(new StorageEvent('storage', { key: 'theme' }))
    expect(replace).not.toHaveBeenCalled()
    localStorage.setItem(KEY, '{not json')
    hear()
    expect(replace).toHaveBeenCalledWith('/login')
  })
})

describe('a session that ends in this tab', () => {
  it('a sign-out is told to the other tabs, once it worked', async () => {
    await openPage('/findings')
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('', { status: 502 }))
    )
    expect(await signOutModule.signOut()).toBe(false)
    expect(localStorage.getItem(KEY)).toBeNull()
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => Response.json({ success: true, confirmed: true }))
    )
    expect(await signOutModule.signOut()).toBe(true)
    expect(JSON.parse(localStorage.getItem(KEY) ?? '{}')).toMatchObject({ signedOut: true })
    expect(localStorage.getItem(KEY)).not.toContain('ann')
    // This tab goes where its own sign-out sends it.
    show()
    expect(replace).not.toHaveBeenCalled()
    expect(assign).toHaveBeenCalledWith('/login')
  })

  it('the page left by a sign-out does not come back with the Back button', async () => {
    await openPage('/findings')
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => Response.json({ success: true, confirmed: true }))
    )
    await signOutModule.signOut()
    restore()
    expect(dataIsVisible()).toBe(false)
    expect(replace).toHaveBeenCalledWith('/login')
  })

  it('a dead session is told to the other tabs with its reason', async () => {
    await openPage('/findings')
    store.endSessionAndSignIn(undefined, { reason: 'session_expired' })
    expect(JSON.parse(localStorage.getItem(KEY) ?? '{}')).toMatchObject({
      reason: 'session_expired',
      signedOut: false,
    })
    expect(actions.localLogoutAction).toHaveBeenCalledTimes(1)
  })

  it('does not end the session again when another tab has: it may be a new one', async () => {
    await openPage('/findings')
    endElsewhere()
    store.endSessionAndSignIn()
    expect(actions.localLogoutAction).not.toHaveBeenCalled()
    expect(replace).toHaveBeenCalledWith('/login')
  })
})
