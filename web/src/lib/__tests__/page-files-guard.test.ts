/**
 * The guard of a page's files (server/docs/specs/lost-page-files.md): a lost
 * file is fetched again, the page reloads once at most, else it says so.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  PART_LOST_EVENT,
  pageFilesGuard,
  inlineSafe,
  pageFilesGuardScript,
  pageStarted,
} from '../page-files-guard'

const OPTIONS = { build: 'v1.0.0+abc', message: 'Not complete.', button: 'Reload' }
const FILE = '/_next/static/chunks/a.js'
const NONCE = 'n-1'
const reload = vi.fn()
const ran: string[] = []
/** What each fetch of a file does, the last one repeated. */
let answers: ('ok' | 'gone' | 'never' | 'html')[] = []
const fetched = vi.fn()

/** Listeners of one guard are taken away again: each test is a page of its own. */
let undo: (() => void)[] = []
let pageNonce = NONCE
function load() {
  undo.forEach((fn) => fn())
  undo = []
  const own = document.createElement('script')
  own.nonce = pageNonce
  const current = vi.spyOn(document, 'currentScript', 'get').mockReturnValue(own)
  pageFilesGuard(OPTIONS)
  current.mockRestore()
}
/** A script of the page; `nonce: ''` is one the page's own scripts add, or an injected one. */
function file(src = FILE, nonce = NONCE) {
  const script = document.createElement('script')
  script.nonce = nonce
  // Not `src` before it is in the page: jsdom fetches nothing either way.
  script.setAttribute('src', src)
  script.async = true
  document.head.append(script)
  return script
}
const fail = (el: Element) => el.dispatchEvent(new Event('error'))
const arrive = (el: Element) => el.dispatchEvent(new Event('load'))
const message = () => document.querySelector('[data-slot="page-files-lost"]')
const wait = (ms: number) => vi.advanceTimersByTimeAsync(ms)

beforeEach(() => {
  vi.useFakeTimers()
  for (const target of [window, document] as EventTarget[]) {
    const add = target.addEventListener.bind(target)
    vi.spyOn(target, 'addEventListener').mockImplementation((type, fn, how) => {
      undo.push(() => target.removeEventListener(type, fn as EventListener, how))
      add(type, fn as EventListener, how)
    })
  }
  sessionStorage.clear()
  document.head.innerHTML = ''
  document.body.innerHTML = '<p>Loading...</p>'
  answers = ['gone']
  pageNonce = NONCE
  ran.length = 0
  reload.mockClear()
  fetched.mockClear()
  vi.stubGlobal('location', {
    href: 'http://localhost/scans',
    origin: 'http://localhost',
    pathname: '/scans',
    reload,
  })
  vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
    fetched(url, init)
    const answer = answers.length > 1 ? answers.shift() : answers[0]
    if (answer === 'never') return new Promise(() => {})
    if (answer === 'gone') return new Response('', { status: 404 })
    const type = answer === 'ok' ? 'application/javascript; charset=UTF-8' : 'text/html'
    return new Response('/* code */', { headers: { 'content-type': type } })
  })
  const append = document.head.appendChild.bind(document.head)
  vi.spyOn(document.head, 'appendChild').mockImplementation((node) => {
    const script = node as unknown as HTMLScriptElement
    if (script.tagName === 'SCRIPT') ran.push(script.getAttribute('src') ?? '')
    return append(node)
  })
})
afterEach(() => {
  undo.forEach((fn) => fn())
  undo = []
  vi.clearAllTimers()
  vi.useRealTimers()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

/** What the browser tells about a file that a content security policy names. */
const policyReport = (src: string, disposition: 'enforce' | 'report' = 'enforce') =>
  Object.assign(new Event('securitypolicyviolation', { bubbles: true }), {
    blockedURI: new URL(src, location.href).href,
    disposition,
  })

describe('pageFilesGuard', () => {
  it('fetches a lost file again and runs it under its own address', async () => {
    answers = ['ok']
    load()
    const heard = vi.fn()
    const el = file()
    el.addEventListener('error', heard)
    fail(el)
    await wait(10)
    expect(ran).toEqual([FILE])
    expect(heard, 'the framework does not give the page up').not.toHaveBeenCalled()
    pageStarted()
    await wait(60_000)
    expect(reload).not.toHaveBeenCalled()
    expect(message()).toBeNull()
  })

  it('reloads once when a file stays lost, and then says so', async () => {
    load()
    fail(file())
    await wait(5000)
    expect(fetched).toHaveBeenCalledTimes(2)
    expect(reload).toHaveBeenCalledTimes(1)
    expect(message()).toBeNull()
    // The same page again, after its reload.
    document.head.innerHTML = ''
    load()
    fail(file())
    await wait(5000)
    expect(reload).toHaveBeenCalledTimes(1)
    expect(message()).toHaveTextContent('Not complete.')
    message()!.querySelector('button')!.click()
    expect(reload).toHaveBeenCalledTimes(2)
  })

  it('takes a file that never answers for lost within 15 seconds in all', async () => {
    answers = ['never']
    load()
    file()
    await wait(9000)
    expect(fetched).toHaveBeenCalledTimes(1)
    expect(reload).not.toHaveBeenCalled()
    await wait(1500)
    expect(reload).toHaveBeenCalledTimes(1)
    document.head.innerHTML = ''
    load()
    file()
    await wait(5500)
    expect(message()).not.toBeNull()
  })

  it('is silent while files still arrive', async () => {
    answers = ['never']
    load()
    const all = Array.from({ length: 12 }, (_, i) => file(`/_next/static/chunks/${i}.js`))
    for (const el of all) {
      await wait(4000)
      arrive(el)
    }
    pageStarted()
    await wait(60_000)
    expect(fetched).not.toHaveBeenCalled()
    expect(reload).not.toHaveBeenCalled()
    expect(message()).toBeNull()
  })

  it('shows the message at once when the tab cannot remember a reload', async () => {
    const blocked = () => {
      throw new Error('blocked')
    }
    vi.stubGlobal('sessionStorage', { getItem: blocked, setItem: blocked, removeItem: blocked })
    load()
    fail(file())
    await wait(5000)
    expect(reload).not.toHaveBeenCalled()
    expect(message()).not.toBeNull()
  })

  it('never reloads over typed text, and leaves it readable', async () => {
    document.body.innerHTML = '<input />'
    load()
    const input = document.querySelector('input')!
    input.value = 'someone@example.com'
    input.dispatchEvent(new Event('input', { bubbles: true }))
    fail(file())
    await wait(5000)
    expect(reload).not.toHaveBeenCalled()
    expect((message() as HTMLElement).style.top).toBe('auto')
    expect(input.value).toBe('someone@example.com')
  })

  it('takes the message back when the page starts after all', async () => {
    sessionStorage.setItem('oc-files-reloaded', `${OPTIONS.build}|/scans`)
    answers = ['never']
    load()
    const el = file()
    await wait(6000)
    expect(message()).not.toBeNull()
    arrive(el)
    pageStarted()
    expect(message()).toBeNull()
    expect(sessionStorage.getItem('oc-files-reloaded')).toBeNull()
  })

  it('once the page works, a late file is a missing part, never a reload', async () => {
    const part = vi.fn()
    answers = ['never']
    load()
    pageStarted()
    await wait(120_000)
    window.addEventListener(PART_LOST_EVENT, part)
    file('/_next/static/chunks/dialog.js')
    await wait(20_000)
    window.removeEventListener(PART_LOST_EVENT, part)
    expect(part).toHaveBeenCalledTimes(1)
    expect(reload).not.toHaveBeenCalled()
    expect(message()).toBeNull()
  })

  it('is still a first load while the page waits behind its placeholder', async () => {
    const heard = vi.fn()
    document.body.innerHTML = '<div data-page-loading>Loading...</div>'
    load()
    pageStarted()
    const el = file()
    el.addEventListener('error', heard)
    fail(el)
    await wait(5000)
    expect(heard).not.toHaveBeenCalled()
    expect(reload).toHaveBeenCalledTimes(1)
  })

  it('says nothing while only the page’s data is slow', async () => {
    document.body.innerHTML = '<div data-page-loading>Loading...</div>'
    load()
    pageStarted()
    await wait(60_000)
    expect(reload).not.toHaveBeenCalled()
    expect(message()).toBeNull()
  })

  it('leaves other scripts alone', async () => {
    load()
    pageStarted()
    fail(file('https://challenges.example.com/api.js'))
    await wait(20_000)
    expect(fetched).not.toHaveBeenCalled()
  })

  // It runs what it fetched with the page's nonce, so what the content security
  // policy refused must stay refused.
  it.each([
    ['the path only in the query string', '/files/42?x=/_next/static/a.js'],
    ['the path only in the fragment', '/files/42#/_next/static/a.js'],
    ['another origin', 'https://evil.example.com/_next/static/a.js'],
    ['another origin without a scheme', '//evil.example.com/_next/static/a.js'],
    ['a path that climbs out', '/_next/static/../../files/42'],
    ['a path that climbs out, encoded dots', '/_next/static/%2e%2e/%2e%2e/files/42'],
    ['a path that climbs out, encoded slashes', '/_next/static/..%2f..%2ffiles%2f42'],
    ['a path that climbs out, encoded twice', '/_next/static/..%252f..%252ffiles'],
    ['a path that climbs out, backslashes', '/_next/static/..\\..\\files\\42'],
    ['the path further in', '/files/_next/static/a.js'],
  ])('never fetches or runs %s', async (_, src) => {
    answers = ['ok']
    load()
    fail(file(src))
    file(src)
    await wait(8000)
    expect(fetched).not.toHaveBeenCalled()
    expect(ran).toEqual([])
  })

  it('a foreign address causes neither a reload, nor the message, nor the notice', async () => {
    const part = vi.fn()
    const foreign = ['https://evil.example.com/_next/static/a.js', '/files/42?x=/_next/static/a.js']
    const spoil = () => {
      for (const src of foreign)
        for (const nonce of ['', NONCE]) {
          fail(file(src, nonce))
          fail(file(src, nonce))
          file(src, nonce)
        }
    }
    // While the page still waits behind its placeholder, and once it works.
    document.body.innerHTML = '<div data-page-loading>Loading...</div>'
    load()
    window.addEventListener(PART_LOST_EVENT, part)
    pageStarted()
    spoil()
    await wait(30_000)
    document.body.innerHTML = '<p>Scans</p>'
    await wait(3000)
    expect(document.documentElement).toHaveAttribute('data-page-started')
    spoil()
    await wait(30_000)
    window.removeEventListener(PART_LOST_EVENT, part)
    expect(fetched).not.toHaveBeenCalled()
    expect(reload).not.toHaveBeenCalled()
    expect(message()).toBeNull()
    expect(part).not.toHaveBeenCalled()
  })

  it('a script the policy refused is not a lost file, whatever its address is', async () => {
    const part = vi.fn()
    window.addEventListener(PART_LOST_EVENT, part)
    const src = '/_next/static/chunks/put-in.js'
    const refuse = (order: 'before' | 'after') => {
      const el = file(src, '')
      const refusal = () => el.dispatchEvent(policyReport(src))
      if (order === 'before') refusal()
      fail(el)
      if (order === 'after') refusal()
    }
    // The page runs and still waits behind its placeholder.
    document.body.innerHTML = '<div data-page-loading>Loading...</div>'
    load()
    pageStarted()
    refuse('after')
    // The page draws itself anew and the tag stands there again.
    file(src, '')
    await wait(30_000)
    document.body.innerHTML = '<p>Scans</p>'
    await wait(3000)
    expect(document.documentElement).toHaveAttribute('data-page-started')
    refuse('before')
    await wait(30_000)
    window.removeEventListener(PART_LOST_EVENT, part)
    expect(fetched).not.toHaveBeenCalled()
    expect(reload).not.toHaveBeenCalled()
    expect(message()).toBeNull()
    expect(part).not.toHaveBeenCalled()
  })

  it('a refusal reported late takes the file and the message away', async () => {
    const src = '/_next/static/chunks/put-in.js'
    load()
    const put = file(src, '')
    await wait(300)
    pageStarted()
    await wait(11_000)
    expect(reload).toHaveBeenCalledTimes(1)
    load()
    await wait(300)
    pageStarted()
    await wait(6000)
    expect(message()).not.toBeNull()
    // A policy that only reports has not refused the file: it stays counted.
    put.dispatchEvent(policyReport(src, 'report'))
    await wait(1000)
    expect(message()).not.toBeNull()
    put.dispatchEvent(policyReport(src))
    await wait(1000)
    expect(message()).toBeNull()
    expect(document.documentElement).toHaveAttribute('data-page-started')
  })

  it('a refused tag that names a real file does not hide the real one', async () => {
    answers = ['ok']
    load()
    const put = file(FILE, '')
    put.dispatchEvent(policyReport(FILE))
    fail(put)
    fail(file())
    await wait(3000)
    expect(fetched).toHaveBeenCalledTimes(1)
    pageStarted()
    await wait(3000)
    expect(document.documentElement).toHaveAttribute('data-page-started')
    expect(reload).not.toHaveBeenCalled()
  })

  it('takes a style file by the same rule', async () => {
    answers = ['ok']
    load()
    for (const href of [
      '/files/42?x=/_next/static/a.css',
      'https://evil.example.com/_next/static/a.css',
    ]) {
      const link = document.createElement('link')
      link.rel = 'stylesheet'
      link.setAttribute('href', href)
      document.head.append(link)
      fail(link)
    }
    await wait(8000)
    expect(fetched).not.toHaveBeenCalled()
  })

  it.each([
    ['a script without the nonce', '', NONCE],
    ['a script with another nonce', 'guess', NONCE],
    ['any script when the page has no nonce', '', ''],
  ])('never fetches or runs %s', async (_, nonce, own) => {
    answers = ['ok']
    pageNonce = own
    load()
    fail(file(FILE, nonce))
    file('/_next/static/chunks/late.js', nonce)
    await wait(8000)
    expect(fetched).not.toHaveBeenCalled()
    expect(ran).toEqual([])
  })

  it('refuses a redirect and an answer that is no script', async () => {
    answers = ['html']
    load()
    fail(file())
    await wait(5000)
    expect(fetched).toHaveBeenCalledTimes(2)
    expect(fetched.mock.calls[0][0]).toBe(`http://localhost${FILE}`)
    expect(fetched.mock.calls[0][1]).toMatchObject({ redirect: 'error' })
    expect(ran).toEqual([])
    expect(reload).toHaveBeenCalledTimes(1)
  })

  it('a part the bundler adds: its own second try counts, then the page is lost', async () => {
    load()
    const heard = vi.fn()
    const first = file(FILE, '')
    first.addEventListener('error', heard)
    fail(first)
    first.remove()
    expect(heard, 'the bundler hears it and tries again').toHaveBeenCalledTimes(1)
    await wait(600)
    const second = file(FILE, '')
    await wait(300)
    arrive(second)
    await wait(3000)
    expect(reload).not.toHaveBeenCalled()
    const other = '/_next/static/chunks/b.js'
    for (let i = 0; i < 2; i++) {
      const el = file(other, '')
      fail(el)
      el.remove()
      await wait(400)
    }
    expect(reload).toHaveBeenCalledTimes(1)
    expect(fetched).not.toHaveBeenCalled()
  })

  it('a part the bundler adds that never answers: one reload, or the notice once the page works', async () => {
    const part = vi.fn()
    load()
    file(FILE, '')
    await wait(10_500)
    expect(reload).toHaveBeenCalledTimes(1)
    document.head.innerHTML = ''
    load()
    window.addEventListener(PART_LOST_EVENT, part)
    pageStarted()
    await wait(5000)
    file('/_next/static/chunks/dialog.js', '')
    await wait(14_000)
    window.removeEventListener(PART_LOST_EVENT, part)
    expect(part).toHaveBeenCalledTimes(1)
    expect(reload).toHaveBeenCalledTimes(1)
    expect(fetched).not.toHaveBeenCalled()
  })

  it('runs as text, on its own', () => {
    const text = pageFilesGuardScript({ ...OPTIONS, message: '</script>' })
    expect(text).not.toContain('</script>')
    expect(text).toContain(`'${PART_LOST_EVENT}'`.replaceAll("'", '')) // the same event name
    // Nothing from outside its body: every name it uses is its own or the browser's.
    expect(() => new Function(text)).not.toThrow()
  })
  it.each(['<!--', '<script', '</script', '<SCRIPT', '</Script'])(
    'cannot hold %s, in its code or in a text',
    (part) => {
      expect(inlineSafe(`a${part}b`).toLowerCase()).not.toContain(part.toLowerCase())
      const text = pageFilesGuardScript({ build: part, message: part, button: part })
      expect(text).not.toMatch(/<!--|<\/?script/i)
    }
  )

  it('means the same after a minifier dropped the spaces', () => {
    const run = (code: string) => new Function('a', 'b', `return ${code}`)(1, 2)
    expect(run(inlineSafe('a<!--b'))).toBe(run('a < !--b'))
  })
})
