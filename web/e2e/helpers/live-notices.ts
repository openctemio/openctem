import type { Page } from '@playwright/test'

/** What the bell reads again when a notice is pushed. */
const READ_AGAIN = '/api/v1/notifications/unread-count'

/** Whether a WebSocket frame pushes a notice (the bell reacts to the same). */
function isNotice(payload: string | Buffer): boolean {
  try {
    const message = JSON.parse(payload.toString())
    return message?.type === 'event' && message?.data?.type === 'notification'
  } catch {
    return false
  }
}

/**
 * Tells the reads a pushed notice causes from the reads of a page load. The
 * platform can store a notice at any time, for example when a refresh finds
 * something new, and the bell then rightly reads its count again. That read
 * says nothing about the page that happens to be open.
 *
 * Each notice that reached the page excuses one read of the count, only after
 * the notice. A page that asks by itself still counts.
 */
export function watchNotices(page: Pick<Page, 'on' | 'off'>) {
  let excused = 0
  const onSocket = (socket: {
    on(event: 'framereceived', listener: (frame: { payload: string | Buffer }) => void): unknown
  }) => {
    socket.on('framereceived', ({ payload }) => {
      if (isNotice(payload)) excused++
    })
  }
  page.on('websocket', onSocket)
  return {
    /** True once per notice: this read followed a pushed notice. */
    causedRead(method: string, path: string): boolean {
      if (method !== 'GET' || path !== READ_AGAIN || excused === 0) return false
      excused--
      return true
    },
    stop: () => page.off('websocket', onSocket),
  }
}
