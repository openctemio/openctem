import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  createDraftSaver,
  SaveConflict,
  SaveRefused,
  type DraftText,
  type SaverState,
} from '../draft-saver'

type Save = (d: DraftText) => Promise<{ revision: number; secretLine?: number }>

function setup(save: Save, keep = true) {
  const copies: (DraftText | null)[] = []
  const states: SaverState[] = []
  const saver = createDraftSaver({
    revision: 1,
    save,
    keepCopy: (d) => {
      copies.push(d)
      return keep
    },
    dropCopy: () => copies.push(null),
    onState: (s) => states.push(s),
  })
  return { saver, copies, states, last: () => states.at(-1)! }
}

describe('draft saver', () => {
  beforeEach(() => {
    vi.useFakeTimers()
  })
  afterEach(() => vi.useRealTimers())

  it('saves once after a pause, with the revision it started from', async () => {
    const save = vi.fn<Save>(async (d) => ({ revision: d.revision + 1 }))
    const { saver, last } = setup(save)
    saver.edit('a.md', 'one')
    saver.edit('a.md', 'one two')
    expect(last().phase).toBe('waiting')
    await vi.advanceTimersByTimeAsync(1000)
    expect(save.mock.calls).toEqual([[{ revision: 1, title: 'a.md', text: 'one two' }]])
    expect(last()).toMatchObject({ phase: 'saved', revision: 2, unsaved: false })
  })

  it('never runs two saves at once; the next one starts from the new revision', async () => {
    let finish: (v: { revision: number }) => void = () => {}
    const save = vi.fn<Save>(() => new Promise((r) => (finish = r)))
    const { saver, last } = setup(save)
    saver.edit('a', 'one')
    await vi.advanceTimersByTimeAsync(1000)
    saver.edit('a', 'one two')
    await vi.advanceTimersByTimeAsync(5000)
    expect(save).toHaveBeenCalledTimes(1)
    finish({ revision: 2 })
    await vi.advanceTimersByTimeAsync(1000)
    expect(save.mock.calls[1][0]).toEqual({ revision: 2, title: 'a', text: 'one two' })
    finish({ revision: 3 })
    await vi.advanceTimersByTimeAsync(0)
    expect(last()).toMatchObject({ phase: 'saved', revision: 3, unsaved: false })
  })

  // Scenario 17.
  it('keeps the text in the browser while the connection is gone, and saves when it is back', async () => {
    let down = true
    const save = vi.fn<Save>(async (d) => {
      if (down) throw new TypeError('Failed to fetch')
      return { revision: d.revision + 1 }
    })
    const { saver, copies, last } = setup(save)
    saver.edit('a', 'typed')
    await vi.advanceTimersByTimeAsync(1000)
    expect(last()).toMatchObject({ phase: 'offline', unsaved: true, copy: 'kept' })
    saver.edit('a', 'typed more')
    await vi.advanceTimersByTimeAsync(1000)
    expect(copies.at(-1)).toEqual({ revision: 1, title: 'a', text: 'typed more' })
    down = false
    window.dispatchEvent(new Event('online'))
    await vi.advanceTimersByTimeAsync(1000)
    expect(last()).toMatchObject({ phase: 'saved', unsaved: false, copy: 'none' })
    expect(copies.at(-1)).toBeNull()
  })

  it('tries again by itself', async () => {
    let n = 0
    const save = vi.fn<Save>(async (d) => {
      if (n++ < 2) throw new TypeError('Failed to fetch')
      return { revision: d.revision + 1 }
    })
    const { saver, last } = setup(save)
    saver.edit('a', 'x')
    await vi.advanceTimersByTimeAsync(60_000)
    expect(last().phase).toBe('saved')
  })

  it('says that the text is only on this screen when no copy may be kept', async () => {
    const { saver, last } = setup(async () => {
      throw new TypeError('Failed to fetch')
    }, false)
    saver.edit('a', 'password: x')
    await vi.advanceTimersByTimeAsync(1000)
    expect(last()).toMatchObject({ phase: 'offline', copy: 'screen' })
  })

  it('stops at a conflict and saves over it only when told to', async () => {
    const save = vi
      .fn<Save>()
      .mockRejectedValueOnce(
        new SaveConflict({ revision: 5, by: 'Lê Hà', at: '2026-12-01T10:00:00Z' })
      )
      .mockResolvedValue({ revision: 6 })
    const { saver, last } = setup(save)
    saver.edit('a', 'mine')
    await vi.advanceTimersByTimeAsync(1000)
    expect(last()).toMatchObject({
      phase: 'conflict',
      conflict: { by: 'Lê Hà' },
      unsaved: true,
      copy: 'kept',
    })
    saver.edit('a', 'mine still')
    await vi.advanceTimersByTimeAsync(120_000)
    window.dispatchEvent(new Event('online'))
    await saver.flush()
    expect(save).toHaveBeenCalledTimes(1)
    await saver.keepMine(5)
    expect(save.mock.calls[1][0]).toEqual({ revision: 5, title: 'a', text: 'mine still' })
    expect(last()).toMatchObject({ phase: 'saved', revision: 6 })
  })

  it('shows why the server refused the text, and tries again only after a change', async () => {
    const save = vi
      .fn<Save>()
      .mockRejectedValueOnce(new SaveRefused('Too large'))
      .mockResolvedValue({ revision: 2 })
    const { saver, last } = setup(save)
    saver.edit('a', 'big')
    await vi.advanceTimersByTimeAsync(120_000)
    expect(save).toHaveBeenCalledTimes(1)
    expect(last()).toMatchObject({ phase: 'refused', reason: 'Too large', unsaved: true })
    saver.edit('a', 'small')
    await vi.advanceTimersByTimeAsync(1000)
    expect(last().phase).toBe('saved')
  })

  it('flush answers whether everything is saved', async () => {
    const ok = setup(async (d) => ({ revision: d.revision + 1 }))
    ok.saver.edit('a', 'x')
    await expect(ok.saver.flush()).resolves.toBe(true)
    const bad = setup(async () => {
      throw new TypeError('Failed to fetch')
    })
    bad.saver.edit('a', 'x')
    await expect(bad.saver.flush()).resolves.toBe(false)
  })

  it('keeps a copy when the page is closed before the pause is over', () => {
    const { saver, copies } = setup(async () => ({ revision: 2 }))
    saver.edit('a', 'last word')
    window.dispatchEvent(new Event('pagehide'))
    expect(copies).toEqual([{ revision: 1, title: 'a', text: 'last word' }])
    saver.stop()
  })

  it('does nothing when the text is what was saved', async () => {
    const save = vi.fn<Save>(async () => ({ revision: 2 }))
    const { saver, last } = setup(save)
    saver.start({ title: 'a', text: 'same' })
    saver.edit('a', 'other')
    saver.edit('a', 'same')
    await vi.advanceTimersByTimeAsync(5000)
    expect(save).not.toHaveBeenCalled()
    expect(last().unsaved).toBe(false)
  })
})
