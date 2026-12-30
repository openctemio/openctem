import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import {
  CLIENT_ERRORS_ENDPOINT,
  classifyError,
  errorClassOf,
  errorPlaceOf,
  installClientErrorListeners,
  reportClientError,
  resetClientErrorThrottle,
  routePatternOf,
  setClientErrorRoute,
} from '@/lib/client-errors'
import { reportRouteError } from '@/lib/error-reporting'

describe('client error reporting', () => {
  let beacon: ReturnType<typeof vi.fn>

  beforeEach(() => {
    resetClientErrorThrottle()
    beacon = vi.fn(async () => new Response(null, { status: 204 }))
    vi.stubGlobal('fetch', beacon)
    document.cookie = 'csrf_token=page-token; path=/'
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
    document.cookie = 'csrf_token=; max-age=0; path=/'
  })

  async function sentBodies(): Promise<unknown[]> {
    return beacon.mock.calls.map(([, init]) => JSON.parse((init as RequestInit).body as string))
  }

  it('classifies chunk-load failures, including the module factory error after a deploy', () => {
    const cases = [
      Object.assign(new Error('Loading chunk 123 failed.'), { name: 'ChunkLoadError' }),
      new Error('Failed to fetch dynamically imported module: https://x/_next/static/chunks/a.js'),
      new Error(
        'Module 1234 was instantiated because it was required from module 5678, but the module factory is not available.'
      ),
    ]
    for (const err of cases) expect(classifyError(err, 'render')).toBe('chunk_load')
    expect(classifyError(new TypeError('x is undefined'), 'render')).toBe('render')
    expect(classifyError('plain string', 'unhandled')).toBe('unhandled')
  })

  it('sends fixed values only: no message, stack, address or user detail', async () => {
    setClientErrorRoute('/findings/[id]')
    const err = new TypeError("Cannot read properties of undefined (reading 'alice@example.com')")
    err.stack = '    at https://app.example.com/findings/0190a5b4?owner=alice:12:34'
    reportClientError('render', err)
    expect(beacon).toHaveBeenCalledTimes(1)
    expect(beacon.mock.calls[0][0]).toBe(CLIENT_ERRORS_ENDPOINT)
    const bodies = await sentBodies()
    expect(bodies).toEqual([
      {
        kind: 'render',
        error_class: 'TypeError',
        route: '/findings/[id]',
        web_version: 'dev',
        place: 'outside',
      },
    ])
    expect(JSON.stringify(bodies)).not.toMatch(/alice|0190a5b4|example\.com/)
  })

  it('falls back to the address with every non-word segment replaced', async () => {
    window.history.pushState({}, '', '/findings/0190a5b4-1c2d-7e3f-8a9b-0c1d2e3f4a5b?q=alice')
    reportClientError('unhandled', 'a string')
    expect(await sentBodies()).toEqual([
      { kind: 'unhandled', error_class: 'other', route: '/findings/[param]', web_version: 'dev' },
    ])
    window.history.pushState({}, '', '/')
  })

  it('names the error class from the fixed list', () => {
    expect(errorClassOf(new TypeError('x is undefined'))).toBe('TypeError')
    expect(errorClassOf(new ReferenceError('y is not defined'))).toBe('ReferenceError')
    expect(errorClassOf(new SyntaxError('bad'))).toBe('SyntaxError')
    expect(errorClassOf(new RangeError('bad'))).toBe('RangeError')
    expect(errorClassOf(new Error('plain'))).toBe('Error')
    expect(errorClassOf(new TypeError('Failed to fetch'))).toBe('NetworkError')
    expect(errorClassOf(new TypeError('Load failed'))).toBe('NetworkError')
    expect(errorClassOf(new TypeError('NetworkError when attempting to fetch resource.'))).toBe(
      'NetworkError'
    )
    expect(
      errorClassOf(Object.assign(new Error('Loading chunk 9 failed.'), { name: 'ChunkLoadError' }))
    ).toBe('ChunkLoadError')
    expect(errorClassOf(Object.assign(new Error('x'), { name: 'alice@example.com' }))).toBe('other')
    expect(errorClassOf('a string')).toBe('other')
    expect(errorClassOf(undefined)).toBe('other')
  })

  it('turns an address into its route template', () => {
    const id = '0190a5b4-1c2d-7e3f-8a9b-0c1d2e3f4a5b'
    expect(routePatternOf('/')).toBe('/')
    expect(routePatternOf(`/findings/${id}`, { id })).toBe('/findings/[id]')
    expect(routePatternOf('/threat-intel/cve/CVE-2026-12345', { cve: 'CVE-2026-12345' })).toBe(
      '/threat-intel/cve/[cve]'
    )
    expect(routePatternOf('/docs/a/b', { slug: ['a', 'b'] })).toBe('/docs/[...slug]')
    // A lower-case dynamic value is still replaced when the params name it.
    expect(routePatternOf('/teams/platform', { team: 'platform' })).toBe('/teams/[team]')
    // Without params, anything that is not a plain word is replaced.
    expect(routePatternOf(`/findings/${id}/edit?x=1#y`)).toBe('/findings/[param]/edit')
    expect(routePatternOf('/users/alice%40example.com')).toBe('/users/[param]')
  })

  it('sends the CSRF header and survives a reload (keepalive)', () => {
    reportClientError('render')
    const init = beacon.mock.calls[0][1] as RequestInit
    expect(init).toMatchObject({ method: 'POST', keepalive: true })
    expect((init.headers as Record<string, string>)['X-CSRF-Token']).toBe('page-token')
  })

  it('throttles: one report per kind a minute, ten per page', () => {
    const t0 = 1_000_000
    expect(reportClientError('render', undefined, t0)).toBe(true)
    expect(reportClientError('render', undefined, t0 + 1_000)).toBe(false)
    expect(reportClientError('render', undefined, t0 + 61_000)).toBe(true)
    for (let i = 0; i < 20; i++)
      reportClientError(i % 2 ? 'unhandled' : 'other', undefined, t0 + 200_000 + i * 61_000)
    expect(beacon.mock.calls.length).toBe(10)
  })

  it('reports uncaught errors and rejections, and stops after cleanup', async () => {
    const remove = installClientErrorListeners()
    window.dispatchEvent(
      new ErrorEvent('error', { message: 'boom', error: new ReferenceError('boom') })
    )
    const rejection = new Event('unhandledrejection') as PromiseRejectionEvent
    Object.defineProperty(rejection, 'reason', {
      value: new Error('Importing a module script failed.'),
    })
    window.dispatchEvent(rejection)
    const bodies = (await sentBodies()) as { kind: string; error_class: string }[]
    expect(bodies.map((b) => [b.kind, b.error_class])).toEqual([
      ['unhandled', 'ReferenceError'],
      ['chunk_load', 'ChunkLoadError'],
    ])

    remove()
    resetClientErrorThrottle()
    window.dispatchEvent(new ErrorEvent('error', { message: 'after' }))
    expect(beacon).toHaveBeenCalledTimes(2)
  })

  it('leaves out the notice of a resize observer, and only that', async () => {
    const remove = installClientErrorListeners()
    for (const message of [
      'ResizeObserver loop completed with undelivered notifications.',
      'ResizeObserver loop limit exceeded',
    ])
      window.dispatchEvent(new ErrorEvent('error', { message }))
    expect(beacon).not.toHaveBeenCalled()

    // An error thrown by code is reported, whatever its words are.
    window.dispatchEvent(
      new ErrorEvent('error', {
        message: 'ResizeObserver loop limit exceeded',
        error: new TypeError('ResizeObserver loop limit exceeded'),
      })
    )
    expect(beacon).toHaveBeenCalledTimes(1)
    remove()
  })

  it('says where an error was caught, from a fixed list', async () => {
    const remove = installClientErrorListeners()
    const origins = async () => ((await sentBodies()) as { origin?: string }[]).map((b) => b.origin)
    window.dispatchEvent(new ErrorEvent('error', { message: 'x', error: new TypeError('x') }))
    resetClientErrorThrottle()
    const rejection = new Event('unhandledrejection') as PromiseRejectionEvent
    Object.defineProperty(rejection, 'reason', { value: new TypeError('x') })
    window.dispatchEvent(rejection)
    // A section's boundary caught it: the shell stayed up.
    reportRouteError(new TypeError('x'), '/scoping')
    resetClientErrorThrottle()
    // The root boundary caught it: the whole app was replaced.
    reportRouteError(new TypeError('x'), '/')
    expect(await origins()).toEqual(['event', 'promise', 'page', 'app'])
    remove()
  })

  it('names our own file, line and column, in each browser', () => {
    const at = (stack: string, message = 'x') => {
      const err = new TypeError(message)
      err.stack = stack
      return errorPlaceOf(err)
    }
    const chunk = `${window.location.origin}/_next/static/chunks/0a-b_c~1.f2.js`
    const want = '0a-b_c~1.f2.js:12:345'
    // Chrome, Edge: a header, then the frames.
    expect(
      at(`TypeError: x\n    at fn (${chunk}:12:345)\n    at b (https://a.example/x.js:1:2)`)
    ).toBe(want)
    expect(at(`TypeError: x\n    at ${chunk}:12:345`)).toBe(want)
    expect(at(`TypeError: x\n    at async Object.a [as b] (${chunk}:12:345)`)).toBe(want)
    // Firefox and Safari: the frames only.
    expect(at(`fn@${chunk}:12:345\nb@https://a.example/x.js:1:2`)).toBe(want)
    expect(at(`@${chunk}:12:345`)).toBe(want)
    // The browser's own functions are not a place: the caller is.
    expect(at(`TypeError: x\n    at Array.map (<anonymous>)\n    at fn (${chunk}:12:345)`)).toBe(
      want
    )
    expect(at(`map@[native code]\nfn@${chunk}:12:345`)).toBe(want)
    // A query (a deployment id) is not part of the name.
    expect(at(`TypeError: x\n    at fn (${chunk}?dpl=alice:12:345)`)).toBe(want)
  })

  it('says "outside" for any other file, and names nothing of it', () => {
    const own = window.location.origin
    const frames = [
      'chrome-extension://abcdefghijklmnop/content.js:1:2',
      'https://other.example/_next/static/chunks/a.js:1:2',
      `${own}/findings/0190a5b4:1:2`,
      `${own}/_next/static/../../alice.js:1:2`,
      `${own}/_next/static/chunks/alice@example.com.js:1:2`,
      `${own}/_next/static/chunks/${'a'.repeat(81)}.js:1:2`,
      `${own}/_next/static/chunks/a.js:12345678:2`,
      'webkit-masked-url://hidden/:1:2',
      '<anonymous>:1:2',
      'blob:' + own + '/0190a5b4:1:2',
    ]
    for (const frame of frames) {
      for (const stack of [`TypeError: x\n    at fn (${frame})`, `fn@${frame}`]) {
        const err = new TypeError('x')
        // Our own file further down does not make it ours.
        err.stack = `${stack}\n    at b (${own}/_next/static/chunks/ours.js:3:4)`
        expect(errorPlaceOf(err), stack).toBe('outside')
      }
    }
  })

  it('does not take a place from the words of the message', () => {
    const own = window.location.origin
    const message = `x\n    at fn (${own}/_next/static/chunks/fake.js:1:2)`
    const err = new TypeError(message)
    err.stack = `TypeError: ${message}\n    at c (https://other.example/a.js:1:2)`
    expect(errorPlaceOf(err)).toBe('outside')
  })

  it('leaves the place out when there is no stack to read', () => {
    expect(errorPlaceOf(undefined)).toBeUndefined()
    expect(errorPlaceOf('at fn (https://other.example/a.js:1:2)')).toBeUndefined()
    const none = new TypeError('x')
    none.stack = undefined
    expect(errorPlaceOf(none)).toBeUndefined()
    const header = new TypeError('x')
    header.stack = 'TypeError: x'
    expect(errorPlaceOf(header)).toBeUndefined()
    const throwing = new TypeError('x')
    Object.defineProperty(throwing, 'stack', {
      get: () => {
        throw new Error('no')
      },
    })
    expect(errorPlaceOf(throwing)).toBeUndefined()
  })

  it('never throws when the request fails', () => {
    beacon.mockImplementation(() => {
      throw new Error('offline')
    })
    expect(() => reportClientError('other')).not.toThrow()
  })
})

describe('route templates the API accepts', () => {
  // Mirrors the API's check (server/internal/infra/http/handler/client_error_handler.go,
  // clientRoutePattern): a route the API does not accept is logged as "unknown".
  const STATIC = /^[a-z][a-z-]{0,39}$/
  const PARAM = /^\[(\.\.\.)?[a-z][a-z_]{0,30}\]$/

  it('every page of the console has an acceptable route template', async () => {
    const fs = await import('node:fs')
    const path = await import('node:path')
    const appDir = path.resolve(__dirname, '../../app')
    const pages: string[] = []
    const walk = (dir: string) => {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        const p = path.join(dir, e.name)
        if (e.isDirectory() && e.name !== '__tests__' && e.name !== 'api') walk(p)
        else if (e.name === 'page.tsx') pages.push(path.relative(appDir, dir))
      }
    }
    walk(appDir)
    expect(pages.length).toBeGreaterThan(50)
    const refused = pages.filter((p) => {
      const segs = p.split(path.sep).filter((s) => s && !/^\(.*\)$/.test(s) && !s.startsWith('@'))
      const route = '/' + segs.join('/')
      return (
        route.length > 160 ||
        segs.length > 10 ||
        segs.some((s) => !STATIC.test(s) && !PARAM.test(s.toLowerCase()))
      )
    })
    expect(refused).toEqual([])
  })
})
