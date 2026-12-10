/**
 * Gallery previews kept for the browser session.
 *
 * The preview endpoint is limited per person (a burst, then one every couple
 * of seconds). Reopening the gallery, or switching tabs, must not spend that
 * budget again for a figure already loaded: each preview lives here for
 * PREVIEW_TTL_MS, whatever happens to the sheet. A person who adds widgets
 * and changes what they count sees the new figure after the TTL or a reload.
 */
import type { WidgetValue } from '../api/widget-data'

export const PREVIEW_TTL_MS = 5 * 60_000

const store = new Map<string, { at: number; value: WidgetValue }>()

export function getCachedPreview(id: string, now = Date.now()): WidgetValue | undefined {
  const hit = store.get(id)
  if (!hit) return undefined
  if (now - hit.at > PREVIEW_TTL_MS) {
    store.delete(id)
    return undefined
  }
  return hit.value
}

export function setCachedPreview(id: string, value: WidgetValue, now = Date.now()): void {
  store.set(id, { at: now, value })
}

/** The person's data changed under the previews (a different organization). */
export function clearPreviewCache(): void {
  store.clear()
}

/** A refused preview (429) is retried after the wait the server asked for. */
export const MAX_PREVIEW_RETRIES = 3
export const PREVIEW_RETRY_FLOOR_MS = 1_500
