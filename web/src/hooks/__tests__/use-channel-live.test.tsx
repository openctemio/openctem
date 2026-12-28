/** "Live" is said only while the server confirmed the subscription. */
import { describe, expect, it, vi } from 'vitest'
import { act, renderHook } from '@testing-library/react'

const ws = vi.hoisted(() => ({ connected: false, subscribe: vi.fn() }))
vi.mock('@/context/websocket-provider', () => ({
  useWebSocket: () => ({ isConnected: ws.connected }),
}))
vi.mock('@/lib/websocket', async (orig) => ({
  ...(await orig<typeof import('@/lib/websocket')>()),
  getWebSocketClient: () => ({ subscribe: ws.subscribe, unsubscribe: async () => undefined }),
}))

import { WebSocketClient } from '@/lib/websocket'
import { useFindingChannel } from '../use-websocket'

describe('useChannel', () => {
  it('a subscription queued while the socket is down is not confirmed', async () => {
    const client = new WebSocketClient({ url: 'ws://localhost/ws' })
    await expect(client.subscribe('finding:1', () => {})).resolves.toBe(false)
  })

  it('is not subscribed before the server confirms', async () => {
    ws.connected = false
    ws.subscribe.mockResolvedValue(false)
    const { result, rerender } = renderHook(() => useFindingChannel('f1'))
    await act(async () => {})
    expect(result.current.isSubscribed).toBe(false)
    ws.connected = true
    ws.subscribe.mockResolvedValue(true)
    rerender()
    await act(async () => {})
    expect(result.current.isSubscribed).toBe(true)
  })

  it('a late confirmation of the previous finding says nothing about this one', async () => {
    ws.connected = true
    let confirmFirst: (v: boolean) => void = () => {}
    ws.subscribe
      .mockReset()
      .mockReturnValueOnce(new Promise<boolean>((r) => (confirmFirst = r)))
      .mockReturnValueOnce(new Promise<boolean>(() => {}))
    const { result, rerender } = renderHook(({ id }) => useFindingChannel(id), {
      initialProps: { id: 'f1' },
    })
    rerender({ id: 'f2' })
    await act(async () => confirmFirst(true))
    expect(result.current.isSubscribed).toBe(false)
  })
})
