/**
 * Streamed answers of the /api/v1/[...path] proxy.
 *
 * The proxy reads JSON and text answers whole before it answers the browser.
 * An event stream (the assistant's answer) must reach the browser event by
 * event instead: its body is passed through, marked so that neither Next's
 * compression nor a reverse proxy in front collects it first.
 *
 * On the routes that answer with a stream the browser's abort is passed on to
 * the API, so closing the panel or pressing Stop ends the run there. Every
 * other request keeps running at the API when the browser goes away.
 */

const UUID = '[0-9a-fA-F-]{36}'

/** POST routes that answer with an event stream (backend path, no query). */
const EVENT_STREAM_ROUTES: readonly RegExp[] = [
  new RegExp(`^assistant/conversations/${UUID}/messages/?$`),
]

/** Whether the request opens an event stream. */
export function opensEventStream(method: string, backendPath: string): boolean {
  return method.toUpperCase() === 'POST' && EVENT_STREAM_ROUTES.some((r) => r.test(backendPath))
}

/** Whether an answer is an event stream. */
export function isEventStream(contentType: string | null): boolean {
  return (contentType ?? '').split(';')[0].trim().toLowerCase() === 'text/event-stream'
}

/**
 * Headers that keep a stream unbuffered: `no-transform` stops compression
 * (which would hold events back), `X-Accel-Buffering` stops nginx.
 */
export const EVENT_STREAM_HEADERS: Readonly<Record<string, string>> = {
  'Cache-Control': 'no-store, no-transform',
  'X-Accel-Buffering': 'no',
}

/** How long the access token must still live when a stream opens (the longest answer plus a margin). */
export const EVENT_STREAM_TOKEN_SECONDS = 180
