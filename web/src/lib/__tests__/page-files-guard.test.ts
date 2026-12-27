/**
 * The guard of a page's files (server/docs/specs/lost-page-files.md): a lost
 * file is fetched again, the page reloads once at most, else it says so.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  PART_LOST_EVENT,
  pageFilesGuard,
  pageFilesGuardScript,
  pageStarted,
} from '../page-files-guard'

const OPTIONS = { build: 'v1.0.0+abc', message: 'Not complete.', button: 'Reload' }
const FILE = '/_next/static/chunks/a.js'
const reload = vi.fn()
const ran: string[] = []
/** What each fetch of a file does, the last one repeated. */
let answers: ('ok' | 'gone' | 'never')[] = []
const fetched = vi.fn()

/** Listeners of one guard are taken away again: each test is a page of its own. */
let undo: (() => void)[] = []
function load() {
  undo.forEach((fn) => fn())
  undo = []
  pageFilesGuard(OPTIONS)
}
function file(src = FILE) {
  const script = document.createElement('script')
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
  ran.length = 0
  reload.mockClear()
  fetched.mockClear()
  vi.stubGlobal('location', {
    href: 'http://localhost/scans',
    pathname: '/scans',
    reload,
  })
  vi.stubGlobal('fetch', async (url: string) => {
    fetched(url)
    const answer = answers.length > 1 ? answers.shift() : answers[0]
    if (answer === 'never') return new Promise(() => {})
    return answer === 'ok' ? new Response('/* code */') : new Response('', { status: 404 })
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

  it('runs as text, on its own', () => {
    const text = pageFilesGuardScript({ ...OPTIONS, message: '</script>' })
    expect(text).not.toContain('</script>')
    expect(text).toContain(`'${PART_LOST_EVENT}'`.replaceAll("'", '')) // the same event name
    // Nothing from outside its body: every name it uses is its own or the browser's.
    expect(() => new Function(text)).not.toThrow()
  })
})
