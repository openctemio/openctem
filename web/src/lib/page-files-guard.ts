/**
 * Repairs the first load of a page whose files got lost on the way
 * (server/docs/specs/lost-page-files.md).
 *
 * A page is about 60 script files. The framework waits for ever for one that
 * failed before it listened, or that never answers: the page stays on
 * "Loading...". This guard is the first inline script of every page, so it runs
 * with none of those files. It watches the files of the page, fetches a lost one
 * again, reloads once, and else says so.
 *
 * `pageFilesGuard` is written into the page as text (`Function.toString`): it
 * must use nothing from outside its own body.
 *
 * It runs text it fetched, with the page's nonce. So it takes only files of this
 * app (`ownFile`) whose own script tag carries that nonce (`mayRun`).
 */

/** Asks for the notice of a missing part, once the page works (deployment-skew.ts). */
export const PART_LOST_EVENT = 'oc:part-lost'

export interface PageFilesGuardOptions {
  /** The running version: one reload for each version and page. */
  build: string
  message: string
  button: string
}

type GuardWindow = Window & {
  /** Set by the guard, called by the app once it runs (`Providers`). */
  __ocPageStarted?: () => void
}

/** Tells the guard that the app runs. */
export function pageStarted(): void {
  ;(window as GuardWindow).__ocPageStarted?.()
}

export function pageFilesGuard(options: PageFilesGuardOptions): void {
  // Nothing arrived for `late`: fetch what is missing again. Nothing arrived for
  // `lost`, the second fetch included: give up. After the reload the person has
  // waited once already.
  const FIRST = { late: 5000, lost: 10_000 }
  const AFTER_RELOAD = { late: 2000, lost: 5000 }
  const TRIES = 2
  /** Fetched again at the same time, so a slow line is not made slower. */
  const AT_ONCE = 4
  const TICK_MS = 250
  const IDLE_TICK_MS = 2000
  const KEY = 'oc-files-reloaded'
  const FILES = '/_next/static/'

  type FileElement = HTMLScriptElement | HTMLLinkElement
  type Known = {
    el: FileElement
    since: number
    done: boolean
    tries: number
    busy: boolean
    lost: boolean
    /** It carries the page's nonce, so the guard may run it. The others are only watched. */
    ours: boolean
    /** Failures of a file that is only watched: the bundler tries it once more itself. */
    failed: number
  }

  const w = window as Window & { __ocPageStarted?: () => void }
  const nonce = (document.currentScript as HTMLScriptElement | null)?.nonce || ''
  const files = new Map<string, Known>()
  /** Files the content security policy refused: refused is not lost. */
  const refused = new Set<string>()
  const mark = `${options.build}|${location.pathname}`
  let last = Date.now()
  let running = false
  let working = false
  let typed = false
  /** A second fetch arrived where the first did not: the others need not wait. */
  let healing = false
  let told: HTMLElement | null = null

  const addressOf = (el: FileElement) =>
    el.tagName === 'SCRIPT' ? el.getAttribute('src') : el.getAttribute('href')
  /**
   * The address of a file of this app, else null. Compared after normalisation:
   * the text alone also matches a query string, another origin or a `..`.
   */
  const ownFile = (address: string | null): string | null => {
    if (!address) return null
    try {
      const url = new URL(address, location.href)
      if (url.origin !== location.origin || !url.pathname.startsWith(FILES)) return null
      // An encoded dot, slash, backslash or percent sign may mean another path to the server.
      return /%(2e|2f|5c|25)/i.test(url.pathname) ? null : url.href
    } catch {
      return null
    }
  }
  /**
   * The guard runs what it fetched with the page's nonce, so a script must carry
   * that nonce itself: one the content security policy refused stays refused.
   */
  const mayRun = (el: FileElement) => el.tagName === 'LINK' || (!!nonce && el.nonce === nonce)
  const asFile = (node: EventTarget | null): FileElement | null => {
    const el = node as FileElement | null
    if (!el || (el.tagName !== 'SCRIPT' && el.tagName !== 'LINK')) return null
    if (el.tagName === 'LINK' && (el as HTMLLinkElement).rel !== 'stylesheet') return null
    if (el.tagName === 'SCRIPT' && (el as HTMLScriptElement).noModule) return null
    const address = ownFile(addressOf(el))
    // A refused tag may name a real file: the page's own tag for it still counts.
    return address && (mayRun(el) || !refused.has(address)) ? el : null
  }
  const arrived = () => {
    last = Date.now()
  }
  const known = (el: FileElement): Known => {
    const address = addressOf(el) as string
    let file = files.get(address)
    if (!file) {
      file = {
        el,
        since: Date.now(),
        done: false,
        tries: 0,
        busy: false,
        lost: false,
        ours: mayRun(el),
        failed: 0,
      }
      files.set(address, file)
      arrived()
      // It may have arrived, or failed, before this script ran.
      const [seen] = performance.getEntriesByName(ownFile(address) as string)
      const status = (seen as PerformanceResourceTiming | undefined)?.responseStatus
      if (status !== undefined) {
        if (status >= 200 && status < 400) file.done = true
        else void again(address, file)
      }
    } else if (file.el !== el && !file.ours) {
      if (mayRun(el)) file.ours = true
      else if (file.done && file.failed) {
        // The bundler's own second try.
        file.done = false
        file.since = Date.now()
        arrived()
      }
      file.el = el
    }
    return file
  }

  /**
   * Runs a file that was fetched as text. The framework knows a file by the
   * `src` of the script that runs, so the script answers with that address.
   */
  const run = (address: string, code: string) => {
    const script = document.createElement('script')
    script.nonce = nonce
    script.text = code
    const own = script.getAttribute.bind(script)
    script.getAttribute = (name: string) => (name === 'src' ? address : own(name))
    document.head.appendChild(script)
  }

  const again = async (address: string, file: Known) => {
    if (!file.ours || file.busy || file.done) return
    if (file.tries >= TRIES) {
      file.lost = true
      return
    }
    file.busy = true
    file.tries++
    try {
      // `no-store`: a request that hangs holds the browser's cache entry.
      const answer = await fetch(ownFile(address) as string, {
        cache: 'no-store',
        credentials: 'same-origin',
        redirect: 'error',
      })
      const type = answer.headers.get('content-type') || ''
      const wanted =
        file.el.tagName === 'SCRIPT'
          ? /^\s*(text|application)\/(x-)?(java|ecma)script\s*(;|$)/i
          : /^\s*text\/css\s*(;|$)/i
      if (!answer.ok || !answer.body || !wanted.test(type)) throw new Error(String(answer.status))
      const reader = answer.body.getReader()
      const decoder = new TextDecoder()
      let code = ''
      for (;;) {
        const { done, value } = await reader.read()
        if (done) break
        arrived()
        code += decoder.decode(value, { stream: true })
      }
      code += decoder.decode()
      if (!file.done) {
        file.done = true
        if (file.el.tagName === 'SCRIPT') run(address, code)
        else {
          const style = document.createElement('style')
          // Addresses in a style file are relative to it.
          style.textContent = code.replace(
            /url\((['"]?)(?!['"]?(?:data:|https?:|\/|#))/g,
            `url($1${address.slice(0, address.lastIndexOf('/') + 1)}`
          )
          document.head.appendChild(style)
        }
        healing = true
      }
      file.busy = false
    } catch {
      file.busy = false
      setTimeout(() => void again(address, file), 1000)
    }
  }

  const mayReload = () => {
    if (typed || working || navigator.onLine === false) return false
    try {
      if (sessionStorage.getItem(KEY) === mark) return false
      sessionStorage.setItem(KEY, mark)
      return sessionStorage.getItem(KEY) === mark
    } catch {
      return false
    }
  }
  const patience = (() => {
    try {
      return sessionStorage.getItem(KEY) === mark ? AFTER_RELOAD : FIRST
    } catch {
      return FIRST
    }
  })()

  const tell = () => {
    if (told || !document.body) return
    told = document.createElement('div')
    told.setAttribute('role', 'alert')
    told.setAttribute('data-slot', 'page-files-lost')
    told.style.cssText =
      'position:fixed;inset:0;z-index:2147483647;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:16px;padding:24px;text-align:center;font:16px/24px system-ui,sans-serif;background:var(--background,Canvas);color:var(--foreground,CanvasText)'
    const text = document.createElement('p')
    text.style.margin = '0'
    text.textContent = options.message
    const button = document.createElement('button')
    button.type = 'button'
    button.textContent = options.button
    button.style.cssText =
      'font:inherit;padding:8px 16px;border:1px solid currentColor;border-radius:6px;background:transparent;color:inherit;cursor:pointer'
    button.onclick = () => location.reload()
    if (typed || (running && !placeholder())) {
      // What the page shows stays readable: a bar at the lower edge.
      told.style.top = 'auto'
      told.style.borderTop = '1px solid currentColor'
    }
    told.append(text, button)
    document.body.appendChild(told)
  }

  const giveUp = () => {
    if (told) return
    if (mayReload()) {
      clearInterval(timer)
      location.reload()
      return
    }
    tell()
  }

  const open = () => [...files.values()].filter((file) => !file.done)

  /** The app runs, but the page itself still waits behind the whole-page placeholder. */
  const placeholder = () => !!document.querySelector('[data-page-loading]')

  const settle = () => {
    if (working || !running || document.readyState === 'loading') return
    if (open().length || placeholder()) return
    working = true
    document.documentElement.setAttribute('data-page-started', '')
    told?.remove()
    told = null
    try {
      // This load worked: a later loss may reload once again.
      sessionStorage.removeItem(KEY)
    } catch {
      // Nothing was remembered.
    }
    clearInterval(timer)
    timer = setInterval(tick, IDLE_TICK_MS)
  }

  const fetchLate = (quiet: number) => {
    const now = Date.now()
    let busy = [...files.values()].filter((file) => file.busy).length
    files.forEach((file, address) => {
      if (!file.ours || file.done || file.busy || file.tries || busy >= AT_ONCE) return
      if (now - file.since < patience.late || (quiet < patience.late && !healing)) return
      busy++
      void again(address, file)
    })
  }

  function tick() {
    document
      .querySelectorAll<FileElement>('script[src],link[rel="stylesheet"]')
      .forEach((el) => asFile(el) && known(el))
    settle()
    const quiet = Date.now() - last
    const waiting = open()
    if (!waiting.length) {
      // Every file is here, yet the page does not run: it broke on the way.
      if (!running && document.readyState !== 'loading' && quiet > patience.lost) giveUp()
      return
    }
    fetchLate(quiet)
    const lost = quiet > patience.lost || waiting.some((file) => file.lost)
    if (!lost) return
    if (!working) return giveUp()
    // Somebody works here: the page stays, a notice says that a part is missing.
    waiting.forEach((file) => {
      file.done = true
    })
    window.dispatchEvent(new Event('oc:part-lost'))
  }

  /** An error that took the whole page with it leaves nothing on the screen. */
  const afterError = () => {
    setTimeout(() => {
      if (document.body && !document.body.innerText?.trim()) giveUp()
    }, 1000)
  }

  document.addEventListener(
    'load',
    (event) => {
      const el = asFile(event.target)
      if (!el) return
      known(el).done = true
      arrived()
    },
    true
  )
  window.addEventListener(
    'error',
    (event) => {
      const el = asFile(event.target)
      if (!el) {
        if (event.target === window) afterError()
        return
      }
      const file = known(el)
      if (working) {
        // The app says what is missing (loadPart, the error pages).
        file.done = true
        return
      }
      if (!mayRun(el)) {
        // Never run here. The bundler tries it once more; after that it is lost.
        file.failed++
        file.done = file.failed < TRIES
        file.lost = !file.done
        return
      }
      // The framework would give the page up; it goes on when the file is here.
      event.stopImmediatePropagation()
      if (!file.done) void again(addressOf(el) as string, file)
    },
    true
  )
  // A script tag that got into the page is refused here. Whatever its address is,
  // it causes no reload and no message.
  document.addEventListener('securitypolicyviolation', (event) => {
    // A policy that only reports lets the file run: it can still get lost.
    if (event.disposition !== 'enforce') return
    const address = ownFile(event.blockedURI)
    if (!address) return
    refused.add(address)
    files.forEach((file, key) => {
      if (ownFile(key) === address && !file.ours) files.delete(key)
    })
  })
  window.addEventListener('unhandledrejection', afterError)
  document.addEventListener(
    'input',
    () => {
      typed = true
    },
    true
  )
  w.__ocPageStarted = () => {
    running = true
    arrived()
    settle()
  }
  let timer = setInterval(tick, TICK_MS)
}

/**
 * Text in an inline script changes how a browser reads the rest of it with
 * `<!--` or `<script`, and ends it with `</script`. A minifier may write the
 * first two (`a<!--b`, `a<script`); with a space the code means the same.
 */
export function inlineSafe(code: string): string {
  return code.replace(/<(?=!--|\/?script)/gi, '< ')
}

/**
 * The guard as the text of an inline script, which the page takes as raw HTML.
 * Only constants and our own texts may ever be passed: the build, and sentences
 * of our dictionary. Never anything from the address, the person or the API.
 */
export function pageFilesGuardScript(options: PageFilesGuardOptions): string {
  // `<` in a value cannot start or end anything.
  const values = JSON.stringify(options).replace(/</g, '\\u003c')
  return `(${inlineSafe(pageFilesGuard.toString())})(${values})`
}
