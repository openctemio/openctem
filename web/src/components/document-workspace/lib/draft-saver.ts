/**
 * Saves a draft while somebody types, one request at a time.
 *
 * Every save names the revision it started from, so nobody's later text is
 * overwritten: another revision is a conflict, and saving stops until the
 * person decides. While the connection is gone the text stays in the browser
 * and saving is tried again by itself.
 */

export interface DraftText {
  revision: number
  title: string
  text: string
}

export interface OtherSave {
  revision: number
  /** Who saved, when the server names somebody. */
  by?: string
  at?: string
}

/** Somebody else saved the draft in between. */
export class SaveConflict extends Error {
  constructor(readonly other: OtherSave) {
    super('The draft changed')
  }
}

/** The server does not take this text; the same text would be refused again. */
export class SaveRefused extends Error {}

export interface SaverState {
  /** clean: nothing typed yet. */
  phase: 'clean' | 'waiting' | 'saving' | 'saved' | 'offline' | 'conflict' | 'refused'
  revision: number
  /** The server does not have what is on the screen. */
  unsaved: boolean
  /** Where unsaved text is: a browser copy, or this screen alone. */
  copy: 'none' | 'kept' | 'screen'
  savedAt?: number
  /** Line that seems to hold a credential, in the saved text. */
  secretLine?: number
  conflict?: OtherSave
  reason?: string
}

export interface DraftSaverOptions {
  revision: number
  save: (draft: DraftText) => Promise<{ revision: number; secretLine?: number }>
  /** Keeps a copy in the browser; false when none may be kept. */
  keepCopy: (draft: DraftText) => boolean
  dropCopy: () => void
  onState: (state: SaverState) => void
}

export interface DraftSaver {
  /** The text as the server has it. */
  start: (saved: { title: string; text: string }) => void
  edit: (title: string, text: string) => void
  /** Saves now. True when the server has everything. */
  flush: () => Promise<boolean>
  /** After a conflict: saves this text over the revision the person has seen. */
  keepMine: (seenRevision: number) => Promise<boolean>
  /** Stops for good. Unsaved text is copied to the browser first. */
  stop: () => void
}

const PAUSE_MS = 800
/** Copying a large text on every letter would make typing slow. */
const COPY_MS = 1000
const RETRY_MS = [3_000, 10_000, 30_000, 60_000]

export function createDraftSaver(opts: DraftSaverOptions): DraftSaver {
  let state: SaverState = { phase: 'clean', revision: opts.revision, unsaved: false, copy: 'none' }
  let saved: { title: string; text: string } | null = null
  let now: { title: string; text: string } | null = null
  let timer: ReturnType<typeof setTimeout> | undefined
  let copyTimer: ReturnType<typeof setTimeout> | undefined
  let running: Promise<boolean> | null = null
  let failures = 0
  let stopped = false

  const set = (next: Partial<SaverState>) => {
    const keys = Object.keys(next) as (keyof SaverState)[]
    if (keys.every((k) => state[k] === next[k])) return
    state = { ...state, ...next }
    if (!stopped) opts.onState(state)
  }
  const current = (): DraftText | null => now && { revision: state.revision, ...now }
  const isSaved = () => !now || (saved?.title === now.title && saved.text === now.text)
  const copyNow = (): SaverState['copy'] => {
    const d = current()
    return !d || isSaved() ? 'none' : opts.keepCopy(d) ? 'kept' : 'screen'
  }
  const copySoon = () => {
    copyTimer ??= setTimeout(() => {
      copyTimer = undefined
      if (state.unsaved) set({ copy: copyNow() })
    }, COPY_MS)
  }
  const later = (ms: number) => {
    clearTimeout(timer)
    if (!stopped) timer = setTimeout(() => void run(), ms)
  }

  async function once(): Promise<boolean> {
    const sent = current()
    if (!sent || isSaved()) return true
    set({ phase: 'saving' })
    try {
      const got = await opts.save(sent)
      saved = { title: sent.title, text: sent.text }
      failures = 0
      const done = isSaved()
      if (done) opts.dropCopy()
      set({
        phase: done ? 'saved' : 'waiting',
        revision: got.revision,
        secretLine: got.secretLine,
        savedAt: Date.now(),
        unsaved: !done,
        copy: done ? 'none' : state.copy,
        conflict: undefined,
        reason: undefined,
      })
      if (!done) later(PAUSE_MS)
      return done
    } catch (err) {
      if (err instanceof SaveConflict) {
        set({ phase: 'conflict', conflict: err.other, copy: copyNow() })
      } else if (err instanceof SaveRefused) {
        set({ phase: 'refused', reason: err.message, copy: copyNow() })
      } else {
        set({ phase: 'offline', copy: copyNow() })
        later(RETRY_MS[Math.min(failures++, RETRY_MS.length - 1)])
      }
      return false
    }
  }

  function run(): Promise<boolean> {
    clearTimeout(timer)
    if (running) return running
    if (stopped || state.phase === 'conflict' || state.phase === 'refused')
      return Promise.resolve(isSaved())
    running = once().finally(() => {
      running = null
    })
    return running
  }

  const online = () => {
    if (state.phase === 'offline') void run()
  }
  const leaving = () => {
    if (!isSaved()) copyNow()
  }
  window.addEventListener('online', online)
  window.addEventListener('pagehide', leaving)

  return {
    start(text) {
      saved = text
      now = text
    },
    edit(title, text) {
      now = { title, text }
      if (state.phase === 'conflict') {
        set({ unsaved: true })
        copySoon()
        return
      }
      if (isSaved()) {
        clearTimeout(timer)
        opts.dropCopy()
        if (!running)
          set({ phase: state.savedAt ? 'saved' : 'clean', unsaved: false, copy: 'none' })
        return
      }
      if (state.phase === 'offline') {
        // The next try is already planned.
        set({ unsaved: true })
        copySoon()
        return
      }
      set({ phase: running ? 'saving' : 'waiting', unsaved: true, reason: undefined })
      if (!running) later(PAUSE_MS)
    },
    async flush() {
      while (!(await run())) if (state.phase !== 'waiting') return false
      return true
    },
    async keepMine(seenRevision) {
      set({ phase: 'waiting', revision: seenRevision, conflict: undefined })
      return run()
    },
    stop() {
      leaving()
      stopped = true
      clearTimeout(timer)
      clearTimeout(copyTimer)
      window.removeEventListener('online', online)
      window.removeEventListener('pagehide', leaving)
    },
  }
}
