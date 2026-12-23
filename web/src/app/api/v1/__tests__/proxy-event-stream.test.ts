/**
 * @vitest-environment node
 *
 * The assistant's answer passes the proxy event by event, marked so nothing in
 * front collects it, and the browser's abort reaches the API. Every other
 * request keeps running at the API when the browser goes away.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cookies } from 'next/headers'
import { NextRequest } from 'next/server'

import { POST as v1POST } from '@/app/api/v1/[...path]/route'
import { isEventStream, opensEventStream } from '@/lib/api/proxy-stream'

const APP = 'https://app.example.test'
const CONVERSATION = '01a12aa1-8071-74f1-999a-9de298f5b787'
const ASK = ['assistant', 'conversations', CONVERSATION, 'messages']

function jwt(expInSeconds: number): string {
  const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url')
  return `${b64({ alg: 'HS256' })}.${b64({ exp: Math.floor(Date.now() / 1000) + expInSeconds })}.sig`
}

describe('API proxy event stream', () => {
  const fetchMock = vi.fn()

  beforeEach(() => {
    const token = jwt(600)
    vi.mocked(cookies).mockImplementation(
      async () =>
        ({
          get: (name: string) =>
            name === 'auth_token'
              ? { name, value: token }
              : name === 'csrf_token'
                ? { name, value: 'c' }
                : undefined,
          set: vi.fn(),
          delete: vi.fn(),
        }) as unknown as Awaited<ReturnType<typeof cookies>>
    )
    vi.stubGlobal('fetch', fetchMock)
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    fetchMock.mockReset()
  })

  const post = (path: string[], signal?: AbortSignal) =>
    v1POST(
      new NextRequest(`${APP}/api/v1/${path.join('/')}`, {
        method: 'POST',
        body: '{}',
        signal,
        headers: { origin: APP, cookie: 'csrf_token=c', 'x-csrf-token': 'c' },
      }),
      { params: Promise.resolve({ path }) }
    )

  it('hands over the first event while the answer is still being written', async () => {
    let write!: ReadableStreamDefaultController<Uint8Array>
    fetchMock.mockResolvedValue(
      new Response(new ReadableStream<Uint8Array>({ start: (c) => void (write = c) }), {
        headers: { 'content-type': 'text/event-stream', 'cache-control': 'no-store' },
      })
    )
    const res = await post(ASK)
    expect(res.headers.get('content-type')).toBe('text/event-stream')
    expect(res.headers.get('cache-control')).toContain('no-transform')
    expect(res.headers.get('x-accel-buffering')).toBe('no')
    const reader = res.body!.getReader()
    write.enqueue(new TextEncoder().encode('event: step\ndata: {}\n\n'))
    const first = await reader.read()
    expect(new TextDecoder().decode(first.value)).toContain('event: step')
    write.close()
  })

  it('passes the abort on for the answer only', async () => {
    fetchMock.mockImplementation(
      async () => new Response('{}', { headers: { 'content-type': 'application/json' } })
    )
    const abort = new AbortController()
    await post(ASK, abort.signal)
    const signal = (fetchMock.mock.calls[0][1] as RequestInit).signal!
    abort.abort()
    expect(signal.aborted).toBe(true)
    await post(['findings', 'bulk'])
    expect((fetchMock.mock.calls[1][1] as RequestInit).signal).toBeUndefined()
  })

  it('names only the ask route', () => {
    expect(opensEventStream('POST', ASK.join('/'))).toBe(true)
    expect(opensEventStream('GET', ASK.join('/'))).toBe(false)
    expect(opensEventStream('POST', 'assistant/conversations/x/messages')).toBe(false)
    expect(isEventStream('text/event-stream; charset=utf-8')).toBe(true)
    expect(isEventStream('text/plain')).toBe(false)
    expect(isEventStream(null)).toBe(false)
  })
})
