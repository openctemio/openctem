/**
 * Recovers a tab that was left open during an upgrade
 * (server/docs/specs/old-tab-after-upgrade.md).
 *
 * Such a tab runs the previous web app. Its server action ids do not exist on
 * the new server, which refuses them with the header below, and script and
 * style files it has not loaded yet are gone. Next.js version-skew protection
 * (`deploymentId` in next.config.ts) covers navigation; this covers the rest:
 *
 * - nothing typed: say so and reload, at most once per tab and version;
 * - something typed: never reload; the page stays and a lasting notice offers
 *   Reload;
 * - a page that keeps its own input over a reload (sign-in) reloads at once.
 *
 * While the tab waits for either, the failed call stays unanswered, so no
 * error page replaces what the person sees.
 */

import { toast } from 'sonner'

import { DEV_VERSION, getAppVersion } from '@/lib/app-version'
import { classifyError, reportClientError } from '@/lib/client-errors'
import { getDictionary, translate } from '@/lib/i18n'
import { PART_LOST_EVENT } from '@/lib/page-files-guard'
import { stashSessionFlash } from '@/lib/session-navigation'
import { hasUnsavedInput } from '@/lib/unsaved-input'

export const ACTION_NOT_FOUND_HEADER = 'x-nextjs-action-not-found'
const RELOAD_STORAGE_KEY = 'oc-skew-reloaded'
const RELOAD_DELAY_MS = 1200
const TOAST_ID = 'deployment-updated'
/** A public file: any answer but a gateway error means the server is there. */
const REACHABLE_URL = '/brand/icon-192.png'

/**
 * What failed: an action the server refused, a file, a file while the server
 * cannot be reached, or a file that is missing again after the reload.
 */
export type OldTabCause = 'action' | 'file' | 'connection' | 'again'

export interface SkewDeps {
  reload?: () => void
  /** Says that the page is about to reload. */
  announce?: (cause: OldTabCause) => void
  /** Says what happened and offers Reload. */
  tell?: (cause: OldTabCause) => void
  storage?: Pick<Storage, 'getItem' | 'setItem'> | null
  delay?: (fn: () => void, ms: number) => void
  reachable?: () => Promise<boolean>
  unsaved?: () => boolean
  version?: string
  loadedByReload?: () => boolean
}

function text(key: string, fallback: string): string {
  return translate(getDictionary(document.documentElement.lang || undefined), key, fallback)
}

const reloadPage = () => window.location.reload()

function announceReload(cause: OldTabCause): void {
  toast.info(
    text('errors.APP_UPDATED_RELOADING', '{product} was updated. Reloading to the latest version.'),
    { id: TOAST_ID, duration: RELOAD_DELAY_MS * 3 }
  )
  // The page looks normal after the reload, so a refused action is named there.
  if (cause === 'action') {
    stashSessionFlash({
      kind: 'info',
      title: text('errors.oldTab.title', '{product} was updated'),
      description: text(
        'errors.oldTab.reloadedAction',
        'Your last action was not carried out. Do it again.'
      ),
    })
  }
}

function tellAndOfferReload(cause: OldTabCause): void {
  const title =
    cause === 'connection' || cause === 'again'
      ? text('errors.oldTab.connectionTitle', 'This part could not load')
      : text('errors.oldTab.title', '{product} was updated')
  const description = {
    action: () =>
      text(
        'errors.oldTab.action',
        'Your last action was not carried out. Copy what you typed, then reload.'
      ),
    file: () => text('errors.oldTab.file', 'Copy what you typed, then reload.'),
    connection: () =>
      text(
        'errors.oldTab.connection',
        'Check your connection, then reload. Copy anything you typed first.'
      ),
    again: () =>
      text(
        'errors.oldTab.again',
        'Reload the page. If this happens again, tell your administrator.'
      ),
  }[cause]()
  toast.info(title, {
    id: TOAST_ID,
    description,
    duration: Infinity,
    // Closing it would count as a click outside an open dialog and close that.
    dismissible: false,
    closeButton: false,
    // An open dialog turns the pointer off for everything outside it.
    className: 'pointer-events-auto',
    action: { label: text('errors.routeError.reload', 'Reload'), onClick: reloadPage },
  })
}

function tabStorage(): SkewDeps['storage'] {
  try {
    return window.sessionStorage
  } catch {
    return null
  }
}

function pageWasReloaded(): boolean {
  const [nav] = performance.getEntriesByType?.('navigation') ?? []
  return (nav as PerformanceNavigationTiming | undefined)?.type === 'reload'
}

async function serverAnswers(): Promise<boolean> {
  try {
    return (await fetch(REACHABLE_URL, { method: 'HEAD', cache: 'no-store' })).status < 500
  } catch {
    return false
  }
}

function runningVersion(): string {
  const { version, commit } = getAppVersion()
  return [version ?? DEV_VERSION, commit].filter(Boolean).join('+')
}

/**
 * mayReload claims the one automatic reload of this version. Without session
 * storage it cannot remember, so a page that a reload loaded gets none.
 */
function mayReload(deps: SkewDeps): boolean {
  const storage = deps.storage === undefined ? tabStorage() : deps.storage
  const version = deps.version ?? runningVersion()
  try {
    if (storage) {
      if (storage.getItem(RELOAD_STORAGE_KEY) === version) return false
      storage.setItem(RELOAD_STORAGE_KEY, version)
      if (storage.getItem(RELOAD_STORAGE_KEY) === version) return true
    }
  } catch {
    // Blocked: decide as without storage.
  }
  return !(deps.loadedByReload ?? pageWasReloaded)()
}

let reloading = false
let keepInput: (() => void) | null = null

/**
 * keepAcrossReload is for a page that can put back what matters after a reload
 * and says itself what happened. `keep` runs just before the reload; it must
 * never store a password.
 */
export function keepAcrossReload(keep: () => void): () => void {
  keepInput = keep
  return () => {
    if (keepInput === keep) keepInput = null
  }
}

/** Returns true when the tab is taken care of: it reloads, or the person was told. */
function recover(cause: OldTabCause, deps: SkewDeps, unsaved: () => boolean): boolean {
  if (reloading) return true
  if (!keepInput && (deps.unsaved ?? unsaved)()) {
    ;(deps.tell ?? tellAndOfferReload)(cause)
    return true
  }
  if (cause === 'connection' || !mayReload(deps)) return false
  reloading = true
  const reload = deps.reload ?? reloadPage
  if (keepInput) {
    keepInput()
    reload()
    return true
  }
  ;(deps.announce ?? announceReload)(cause)
  ;(deps.delay ?? setTimeout)(reload, RELOAD_DELAY_MS)
  return true
}

/** isActionNotFound is true for the answer Next gives to an unknown action id. */
export function isActionNotFound(res: Response | null | undefined): boolean {
  return !!res && !res.ok && res.headers.get(ACTION_NOT_FOUND_HEADER) === '1'
}

/** The error Next's client throws for that answer. */
function isUnknownActionError(error: unknown): boolean {
  return error instanceof Error && error.name === 'UnrecognizedActionError'
}

/** True for an error that a tab of an older version runs into. */
export function isOldTabError(error: unknown): boolean {
  return isUnknownActionError(error) || classifyError(error, 'other') === 'chunk_load'
}

async function recoverFrom(
  error: unknown,
  deps: SkewDeps,
  unsaved: () => boolean
): Promise<boolean> {
  if (isUnknownActionError(error)) return recover('action', deps, unsaved)
  if (!isOldTabError(error)) return false
  const cause = (await (deps.reachable ?? serverAnswers)()) ? 'file' : 'connection'
  return recover(cause, deps, unsaved)
}

/**
 * recoverFromError is for an error page: what it replaced is lost already, so
 * only input that is still on the screen holds the reload back.
 */
export function recoverFromError(error: unknown, deps: SkewDeps = {}): Promise<boolean> {
  return recoverFrom(error, deps, () => hasUnsavedInput({ onScreenOnly: true }))
}

/** recoverMissingPart is for code that loads a part and handles its failure. */
export function recoverMissingPart(error: unknown, deps: SkewDeps = {}): Promise<boolean> {
  return recoverFrom(error, deps, hasUnsavedInput)
}

/**
 * loadPart loads a part of a page on demand (`dynamic`, `lazy`). A file that
 * cannot be loaded never takes the page with it: the part keeps loading, what
 * was typed stays, and a notice says what to do unless the page reloads.
 */
export async function loadPart<T>(load: () => Promise<T>, deps: SkewDeps = {}): Promise<T> {
  try {
    return await load()
  } catch (error) {
    if (!isOldTabError(error)) throw error
    const reachable = await (deps.reachable ?? serverAnswers)()
    const cause = reachable ? 'file' : 'connection'
    if (!recover(cause, deps, hasUnsavedInput)) {
      // Not the first sign of an upgrade any more: operators should see it.
      if (reachable) reportClientError('chunk_load', error, Date.now(), 'page')
      ;(deps.tell ?? tellAndOfferReload)(reachable ? 'again' : 'connection')
    }
    return new Promise<T>(() => {})
  }
}

let installed = false

/**
 * installDeploymentSkewGuard wraps window.fetch once. Every server action goes
 * through fetch, so one wrapper covers all of them, whatever the caller does
 * with the error. Returns the function that restores the original fetch.
 */
export function installDeploymentSkewGuard(deps: SkewDeps = {}): () => void {
  if (typeof window === 'undefined' || installed) return () => {}
  const original = window.fetch
  installed = true
  window.fetch = async function guardedFetch(...args: Parameters<typeof fetch>) {
    const res = await original.apply(window, args)
    if (isActionNotFound(res) && recover('action', deps, hasUnsavedInput)) {
      return new Promise<Response>(() => {})
    }
    return res
  }
  // A file asked for after the start that never answered (page-files-guard.ts).
  const partLost = () => (deps.tell ?? tellAndOfferReload)('connection')
  window.addEventListener(PART_LOST_EVENT, partLost)
  return () => {
    window.fetch = original
    window.removeEventListener(PART_LOST_EVENT, partLost)
    installed = false
  }
}

/** Test hook: a page that has just loaded. */
export function resetDeploymentSkewForTest(): void {
  reloading = false
  keepInput = null
}
