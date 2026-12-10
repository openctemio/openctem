import { describe, expect, it } from 'vitest'
import {
  allocateColumnWidths,
  columnFloor,
  columnsToDrop,
  distribute,
  END_FILLER,
  HYSTERESIS,
  NAME_COMFORT,
  TITLE_SLACK,
  KIND_SIZING,
  mergeNatural,
  nameFloor,
  type SizingColumn,
} from '../column-sizing'
import { KIND_LAYOUT, type ColumnKind } from '../column-meta'

const sum = (m: Map<string, number> | null) => [...(m?.values() ?? [])].reduce((s, w) => s + w, 0)

// A findings-like row: priority, title, location, severity, status, due, created, row menu.
const findings = (title: number, location: number): SizingColumn[] => [
  { id: 'select', kind: 'select', fixed: 40 },
  { id: 'priority', kind: 'priority', natural: 60 },
  { id: 'title', kind: 'name', natural: title },
  { id: 'asset', kind: 'asset', natural: location },
  { id: 'severity', kind: 'severity', natural: 104 },
  { id: 'status', kind: 'status', natural: 150 },
  { id: 'due', kind: 'due', natural: 120 },
  { id: 'created', kind: 'date', natural: 112 },
  { id: 'actions', kind: 'actions', natural: 44 },
]

describe('KIND_SIZING', () => {
  it('covers every column kind with a floor at or below its cap', () => {
    for (const kind of Object.keys(KIND_LAYOUT) as ColumnKind[]) {
      const s = KIND_SIZING[kind]
      expect(s, kind).toBeDefined()
      expect(s.min, kind).toBeLessThanOrEqual(s.max)
      // Only columns that may truncate or wrap take a share of the room.
      if (s.weight > 0) expect(s.shrink, kind).toBe(true)
    }
  })
})

describe('distribute', () => {
  it('shares by weight in whole px and never past an item room', () => {
    const out = distribute(100, [
      { id: 'a', weight: 3, room: 1000 },
      { id: 'b', weight: 1, room: 10 },
    ])
    expect(out.get('b')).toBe(10)
    expect(out.get('a')).toBe(90)
  })
  it('gives nothing to items without weight or room', () => {
    const out = distribute(50, [
      { id: 'a', weight: 0, room: 100 },
      { id: 'b', weight: 1, room: 0 },
    ])
    expect(sum(out)).toBe(0)
  })
  it('handles amounts smaller than the number of items', () => {
    const out = distribute(1, [
      { id: 'a', weight: 1, room: 5 },
      { id: 'b', weight: 1, room: 5 },
    ])
    expect(sum(out)).toBe(1)
  })
})

describe('allocateColumnWidths', () => {
  it('waits for a frame and for every measurement', () => {
    expect(allocateColumnWidths(findings(400, 200), 0)).toBeNull()
    expect(allocateColumnWidths([{ id: 'x', kind: 'text' }], 1000)).toBeNull()
  })

  it('fills the frame exactly and gives the spare room to the name, no other column', () => {
    const w = allocateColumnWidths(findings(400, 200), 1800, 1920)!
    expect(sum(w)).toBe(1800)
    // Whole values keep their content width.
    expect(w.get('severity')).toBe(104)
    expect(w.get('status')).toBe(150)
    expect(w.get('created')).toBe(112)
    // No other column grows past its content (owner 2026-11-30); the name
    // is the one column that flexes (D6), the row menu keeps its content.
    expect(w.get('asset')).toBe(200)
    expect(w.get('actions')).toBe(44)
    expect(w.get('title')).toBe(1800 - (40 + 60 + 200 + 104 + 150 + 120 + 112 + 44))
  })

  it('puts the row menu right after the last column: the name takes the room (D6)', () => {
    const cols: SizingColumn[] = [
      { id: 'name', kind: 'name', natural: 300 },
      { id: 'labels', kind: 'tags', natural: 200 },
      { id: 'findings', kind: 'number', natural: 80 },
      { id: 'actions', kind: 'actions', natural: 48 },
    ]
    const w = allocateColumnWidths(cols, 1400, 1440)!
    expect(sum(w)).toBe(1400)
    expect(w.get('labels')).toBe(200)
    expect(w.get('findings')).toBe(80)
    expect(w.get('actions')).toBe(48)
    expect(w.get('name')).toBe(1400 - 328)
  })

  it('holds a name at its page cap; the row end takes what is still over', () => {
    const cols: SizingColumn[] = [
      { id: 'name', kind: 'name', natural: 300, max: 500 },
      { id: 'findings', kind: 'number', natural: 80 },
      { id: 'actions', kind: 'actions', natural: 48 },
    ]
    const w = allocateColumnWidths(cols, 1400, 1440)!
    expect(w.get('name')).toBe(500)
    expect(w.get('actions')).toBe(1400 - 580)
  })

  it('gives a long value its content before sharing whitespace', () => {
    // Location 500 natural (cap 360): with room it is shown whole.
    const w = allocateColumnWidths(findings(300, 500), 2400, 2560)!
    expect(w.get('asset')).toBeGreaterThanOrEqual(500)
    expect(sum(w)).toBe(2400)
  })

  it('gives a value longer than its cap its content before a long name takes any', () => {
    // A run count with its success rate (218 natural, cap 136) beside a long
    // name: the count was cut at 198 while the name took 888 px.
    const cols: SizingColumn[] = [
      { id: 'name', kind: 'name', natural: 1500 },
      { id: 'runs', kind: 'number', natural: 218 },
      { id: 'last', kind: 'datetime-recent', natural: 108 },
      { id: 'actions', kind: 'actions', natural: 54 },
    ]
    const w = allocateColumnWidths(cols, 1200, 1920)!
    expect(w.get('runs')).toBe(218)
    expect(sum(w)).toBe(1200)
  })

  it('shrinks the flexible columns first, whole values never below content', () => {
    const w = allocateColumnWidths(findings(900, 300), 1000, 1280)!
    expect(sum(w)).toBe(1000)
    expect(w.get('severity')).toBe(104)
    expect(w.get('due')).toBe(120)
    expect(w.get('created')).toBe(112)
    expect(w.get('title')).toBeGreaterThanOrEqual(192)
    expect(w.get('asset')).toBeGreaterThanOrEqual(128)
  })

  it('then the other shrinkable columns, then overflows (the frame scrolls)', () => {
    const w = allocateColumnWidths(findings(900, 300), 700, 768)!
    expect(w.get('title')).toBe(nameFloor(768))
    expect(w.get('asset')).toBe(KIND_SIZING.asset.min)
    // A status is a whole value: it keeps its content.
    expect(w.get('status')).toBe(150)
    expect(sum(w)).toBeGreaterThan(700)
    expect(w.get('severity')).toBe(104)
  })

  it('keeps a page override exact', () => {
    const cols = findings(400, 200).map((c) => (c.id === 'status' ? { ...c, fixed: 133 } : c))
    for (const frame of [700, 1200, 2400]) {
      expect(allocateColumnWidths(cols, frame, frame)!.get('status')).toBe(133)
    }
  })

  it('honours a page floor and cap override', () => {
    const cols = findings(900, 300).map((c) => (c.id === 'title' ? { ...c, min: 260 } : c))
    expect(allocateColumnWidths(cols, 700, 768)!.get('title')).toBe(260)
  })

  it('gives a second name column nothing: the first one flexes', () => {
    const cols: SizingColumn[] = [
      { id: 'name', kind: 'name', natural: 150 },
      { id: 'other', kind: 'name', natural: 210 },
      { id: 'risk', kind: 'risk', natural: 90 },
      { id: 'actions', kind: 'actions', natural: 48 },
    ]
    const w = allocateColumnWidths(cols, 1200, 1440)!
    // The second title reaches its comfort (240), never more.
    expect(w.get('other')).toBe(240)
    expect(w.get('name')).toBe(1200 - 240 - 90 - 48)
  })

  it('never holds a column open past its content with a page floor', () => {
    // Service facts keep 268 px for status, port and "+N" when they have
    // them; a list whose facts line is 90 px wide gets its 90 px (a kind's
    // floor bounds giving way, it never widens a column past its content).
    const cols: SizingColumn[] = [
      { id: 'name', kind: 'name', natural: 300 },
      { id: 'service', kind: 'tags', natural: 90, min: 268, max: 440 },
      { id: 'actions', kind: 'actions', natural: 48 },
    ]
    expect(allocateColumnWidths(cols, 1400, 1440)!.get('service')).toBe(90)
    const full = cols.map((c) => (c.id === 'service' ? { ...c, natural: 520 } : c))
    // Short room: the floor of 268 holds while the facts line is longer.
    expect(allocateColumnWidths(full, 560, 1440)!.get('service')).toBeGreaterThanOrEqual(268)
    expect(allocateColumnWidths(full, 480, 1440)!.get('service')).toBe(268)
  })

  it('gives the room to the row menu when no column is flexible', () => {
    const cols: SizingColumn[] = [
      { id: 'a', kind: 'date', natural: 100 },
      { id: 'b', kind: 'number', natural: 60 },
      { id: 'actions', kind: 'actions', natural: 40 },
    ]
    const w = allocateColumnWidths(cols, 600)!
    expect(sum(w)).toBe(600)
    expect(w.get('a')).toBe(100)
    expect(w.get('b')).toBe(60)
    expect(w.get('actions')).toBe(440)
  })

  it('is stable: the same inputs give the same widths', () => {
    const a = allocateColumnWidths(findings(420, 180), 1500, 1600)
    const b = allocateColumnWidths(findings(420, 180), 1500, 1600)
    expect([...a!]).toEqual([...b!])
  })

  it('stays O(columns) fast on wide tables', () => {
    const cols: SizingColumn[] = Array.from({ length: 40 }, (_, i) => ({
      id: `c${i}`,
      kind: i % 3 === 0 ? 'name' : 'text',
      natural: 80 + i * 7,
    }))
    const t0 = performance.now()
    for (let i = 0; i < 200; i++) allocateColumnWidths(cols, 1000 + i * 10, 1920)
    expect(performance.now() - t0).toBeLessThan(500)
  })
})

describe('mergeNatural', () => {
  const kinds = new Map<string, ColumnKind>([
    ['title', 'name'],
    ['status', 'status'],
    ['seen', 'text'],
  ])
  it('grows a text column whose value got longer (a relative time), never shrinks it', () => {
    const kept = new Map([['seen', 100]])
    expect(mergeNatural(kept, new Map([['seen', 170]]), kinds, true).get('seen')).toBe(170)
    expect(mergeNatural(kept, new Map([['seen', 90]]), kinds, true)).toBe(kept)
  })
  it('takes a first measurement', () => {
    const out = mergeNatural(new Map(), new Map([['title', 300]]), kinds, true)
    expect(out.get('title')).toBe(300)
  })
  it('keeps the title once rows were measured (no jump on page or sort)', () => {
    const kept = new Map([['title', 300]])
    expect(mergeNatural(kept, new Map([['title', 500]]), kinds, true)).toBe(kept)
    expect(mergeNatural(kept, new Map([['title', 200]]), kinds, true)).toBe(kept)
  })
  it('grows a whole value past the hysteresis only, never shrinks it', () => {
    const kept = new Map([['status', 120]])
    expect(mergeNatural(kept, new Map([['status', 120 + HYSTERESIS]]), kinds, true)).toBe(kept)
    expect(mergeNatural(kept, new Map([['status', 100]]), kinds, true)).toBe(kept)
    expect(mergeNatural(kept, new Map([['status', 140]]), kinds, true).get('status')).toBe(140)
  })
  it('does not freeze on a header-only measurement (no rows yet)', () => {
    const kept = new Map([['title', 80]])
    // Headers only: nothing changes yet; the first real rows replace it.
    expect(mergeNatural(kept, new Map([['title', 90]]), kinds, false)).toBe(kept)
  })
})

describe('the title floor holds whatever the data', () => {
  // A findings list: the optional columns drop (Severity, then Signals, then
  // Due) before the title goes under TITLE_COMFORT (240), for titles short
  // or long and a chip or asset column as wide as it gets.
  const list = (
    title: number,
    asset: number,
    labels: number
  ): (SizingColumn & { drop?: number })[] => [
    { id: 'select', kind: 'select', fixed: 40 },
    { id: 'priority', kind: 'priority', natural: 60 },
    { id: 'title', kind: 'name', natural: title },
    { id: 'asset', kind: 'asset', natural: asset },
    { id: 'labels', kind: 'tags', natural: labels, whole: true, drop: 4 },
    { id: 'severity', kind: 'severity', natural: 104, drop: 1 },
    { id: 'signals', kind: 'signals', natural: 140, drop: 2 },
    { id: 'due', kind: 'due', natural: 120, drop: 3 },
    { id: 'status', kind: 'status', natural: 150 },
    { id: 'actions', kind: 'actions', natural: 44 },
  ]
  const settle = (cols: SizingColumn[], frame: number) => {
    const gone = columnsToDrop(cols, frame, 1920)
    const shown = cols.filter((c) => !gone.has(c.id))
    return { gone, widths: allocateColumnWidths(shown, frame, 1920)! }
  }

  it('never gives the title less than its comfort while an optional column is shown', () => {
    for (const title of [190, 200, 213, 239, 240, 300, 600])
      for (const asset of [180, 360, 900])
        for (const labels of [112, 280, 700])
          for (let frame = 900; frame <= 1700; frame += 20) {
            const cols = list(title, asset, labels)
            const { gone, widths } = settle(cols, frame)
            const droppable = cols.filter((c) => c.drop !== undefined)
            const comfort = Math.min(240, title + TITLE_SLACK)
            if (gone.size < droppable.length)
              expect(
                widths.get('title'),
                `title ${title} asset ${asset} labels ${labels} at ${frame}`
              ).toBeGreaterThanOrEqual(comfort)
          }
  })
})

describe('columnsToDrop', () => {
  // A short title (under its floor): the title counts at its floor.
  const cols = () =>
    findings(180, 200).map((c) =>
      c.id === 'severity' ? { ...c, drop: 1 } : c.id === 'due' ? { ...c, drop: 2 } : c
    )
  const floors = (ids: Set<string>) =>
    cols()
      .filter((c) => !ids.has(c.id))
      .reduce((s, c) => s + columnFloor(c, 1920), 0)

  it('drops nothing when the floors fit', () => {
    expect(columnsToDrop(cols(), 1400, 1920).size).toBe(0)
  })
  it('drops by order, 1 first, until the floors fit', () => {
    const all = floors(new Set())
    expect([...columnsToDrop(cols(), all - 10, 1920)]).toEqual(['severity'])
    expect([...columnsToDrop(cols(), all - 110, 1920)]).toEqual(['severity', 'due'])
  })
  it('drops an optional column before cutting a long title under NAME_COMFORT', () => {
    const long = cols().map((c) => (c.id === 'title' ? { ...c, natural: 900 } : c))
    const all = long.reduce((s, c) => s + columnFloor(c, 1920), 0)
    // Room for every floor, but the title would get only its floor.
    expect([...columnsToDrop(long, all + 68, 1920)]).toEqual(['severity'])
    expect(columnsToDrop(long, all + (NAME_COMFORT - 192), 1920).size).toBe(0)
  })
  it('keeps the title at a readable width while another column can still give way', () => {
    const set = [
      { id: 'title', kind: 'name' as const, natural: 500 },
      { id: 'summary', kind: 'text' as const, natural: 300 },
      { id: 'when', kind: 'date' as const, natural: 120 },
    ]
    // 500 + 300 + 120 = 920 wanted; 600 px: the summary goes to its floor
    // (96) before the title goes under 240.
    const widths = allocateColumnWidths(set, 600, 1920)!
    expect(widths.get('title')).toBeGreaterThanOrEqual(240)
    expect(widths.get('summary')).toBeGreaterThanOrEqual(96)
    expect([...widths.values()].reduce((s, w) => s + w, 0)).toBe(600)
    // Shorter still: only then does the title give way, to its floor.
    const tight = allocateColumnWidths(set, 420, 1920)!
    expect(tight.get('summary')).toBe(96)
    expect(tight.get('title')).toBe(204)
  })
  it('counts a title that cannot be cut at its content, as the allocation holds it', () => {
    const title = { id: 'title', kind: 'name' as const, natural: 300, whole: true }
    expect(columnFloor(title, 1920)).toBe(300)
    expect(columnFloor({ ...title, whole: false }, 1920)).toBe(192)
    const set = [title, { id: 'when', kind: 'date' as const, natural: 120, drop: 1 }]
    // Room for the title's floor and the date, not for the whole title: the
    // date drops instead of the table scrolling sideways.
    expect([...columnsToDrop(set, 400, 1920)]).toEqual(['when'])
    const widths = allocateColumnWidths([title], 280, 1920)!
    expect(widths.get('title')).toBe(300)
  })
  it('drops ordered columns first, then the others from the row end; the title stays', () => {
    const out = [...columnsToDrop(cols(), 200, 1920)]
    expect(out.slice(0, 2)).toEqual(['severity', 'due'])
    expect(out).not.toContain('title')
    expect(out).not.toContain('actions')
  })
  it('counts a whole value at its content and a title at its floor', () => {
    expect(columnFloor({ id: 's', kind: 'severity', natural: 120 })).toBe(120)
    expect(columnFloor({ id: 't', kind: 'name', natural: 900 }, 1920)).toBe(192)
    expect(columnFloor({ id: 'x', kind: 'status', fixed: 99 })).toBe(99)
  })
})

describe('content widths: no blank data column, no bare cut', () => {
  it('gives the room over to an empty end column when there is no name or row menu', () => {
    const cols: SizingColumn[] = [
      { id: 'note', kind: 'text', natural: 300 },
      { id: 'when', kind: 'datetime-recent', natural: 120 },
    ]
    const w = allocateColumnWidths(cols, 1200, 1440)!
    expect(w.get('note')).toBe(300)
    expect(w.get('when')).toBe(120)
    expect(w.get(END_FILLER)).toBe(1200 - 420)
    expect(sum(w)).toBe(1200)
  })

  it('gives the room to the name, not an end column, when there is no row menu', () => {
    const cols: SizingColumn[] = [
      { id: 'name', kind: 'name', natural: 300 },
      { id: 'when', kind: 'datetime-recent', natural: 120 },
    ]
    const w = allocateColumnWidths(cols, 1200, 1440)!
    expect(w.get('name')).toBe(1080)
    expect(w.has(END_FILLER)).toBe(false)
  })

  it('adds no end column when the room is all used', () => {
    const cols: SizingColumn[] = [
      { id: 'name', kind: 'name', natural: 900 },
      { id: 'when', kind: 'datetime-recent', natural: 120 },
    ]
    expect(allocateColumnWidths(cols, 800, 1440)!.has(END_FILLER)).toBe(false)
  })

  it('keeps a column whose cells cannot end in an ellipsis at its content when room is short', () => {
    const cols: SizingColumn[] = [
      { id: 'name', kind: 'name', natural: 400 },
      // A time and a badge in an inline-flex row: a text column by kind,
      // but cut bare below its content.
      { id: 'seen', kind: 'text', natural: 230, whole: true },
      { id: 'note', kind: 'text', natural: 300 },
    ]
    const w = allocateColumnWidths(cols, 700, 1440)!
    expect(w.get('seen')).toBe(230)
    expect(w.get('note')!).toBeLessThan(300)
    expect(columnFloor({ id: 'seen', kind: 'text', natural: 230, whole: true })).toBe(230)
    expect(columnFloor({ id: 'note', kind: 'text', natural: 300 })).toBe(96)
  })
})

describe('title columns keep their floor', () => {
  it('holds a list of short names at the name floor (page anatomy: 160 px at 1440)', () => {
    const cols: SizingColumn[] = [
      { id: 'finding', kind: 'name', natural: 110 },
      { id: 'asset', kind: 'asset', natural: 90 },
      { id: 'status', kind: 'status', natural: 100 },
      { id: 'actions', kind: 'actions', natural: 48 },
    ]
    const w = allocateColumnWidths(cols, 1100, 1440)!
    expect(w.get('finding')).toBeGreaterThanOrEqual(192)
    expect(w.get('asset')).toBeGreaterThanOrEqual(160)
    expect(columnFloor(cols[0], 1440)).toBe(192)
  })

  it('drops an optional column before the title goes under its floor', () => {
    const cols = [
      { id: 'finding', kind: 'name' as const, natural: 110 },
      { id: 'note', kind: 'status' as const, natural: 300, drop: 1 },
      { id: 'status', kind: 'status' as const, natural: 100 },
    ]
    expect([...columnsToDrop(cols, 500, 1440)]).toEqual(['note'])
  })
})

describe('columnsToDrop as a last resort', () => {
  it('drops other optional columns from the row end before the frame scrolls', () => {
    const cols = [
      { id: 'name', kind: 'name' as const, natural: 300 },
      { id: 'type', kind: 'status' as const, natural: 150 },
      { id: 'last', kind: 'status' as const, natural: 200 },
      { id: 'runs', kind: 'number' as const, natural: 60, drop: 1 },
      { id: 'actions', kind: 'actions' as const, natural: 48 },
    ]
    // 600 px: dropping Runs is not enough; Last run goes next (from the end).
    expect([...columnsToDrop(cols, 600, 1440)]).toEqual(['runs', 'last'])
  })

  it('never drops the first column, the title or a column the viewer turned on', () => {
    const cols = [
      { id: 'id', kind: 'id' as const, natural: 120 },
      { id: 'name', kind: 'name' as const, natural: 300 },
      { id: 'owner', kind: 'status' as const, natural: 200, keep: true },
    ]
    expect(columnsToDrop(cols, 300, 1440).size).toBe(0)
  })
})

describe('D6: no other column is cut while the name has room to give', () => {
  // The scans list at 1440: a long name beside a type, a last run, a
  // schedule (all text kind) and whole values (/scans, 2026-12-03: the
  // type, the last run and the schedule cut beside a 520 px name).
  const scans = (name: number): SizingColumn[] => [
    { id: 'select', kind: 'select', fixed: 40 },
    { id: 'name', kind: 'name', natural: name },
    { id: 'type', kind: 'text', natural: 150 },
    { id: 'intensity', kind: 'status', natural: 96 },
    { id: 'last_run', kind: 'text', natural: 190 },
    { id: 'recent', kind: 'signals', natural: 96 },
    { id: 'runs', kind: 'number', natural: 64 },
    { id: 'schedule', kind: 'text', natural: 150 },
    { id: 'actions', kind: 'actions', natural: 44 },
  ]

  it('cuts the name first, down to its comfort, before any other column', () => {
    for (const frame of [1116, 1200, 1300, 1400])
      for (const name of [300, 520, 700, 1200]) {
        const w = allocateColumnWidths(scans(name), frame, 1440)!
        const comfort = Math.min(240, name + TITLE_SLACK)
        for (const id of ['type', 'last_run', 'schedule'])
          if (w.get(id)! < scans(name).find((c) => c.id === id)!.natural!)
            expect(w.get('name'), `${id} cut at ${frame} with name ${name}`).toBeLessThanOrEqual(
              comfort
            )
      }
  })

  it('keeps every text column whole at 1116 px (the settings frame)', () => {
    const w = allocateColumnWidths(scans(560), 1116, 1440)!
    expect(w.get('type')).toBe(150)
    expect(w.get('last_run')).toBe(190)
    expect(w.get('schedule')).toBe(150)
    expect(w.get('name')).toBe(1116 - (40 + 150 + 96 + 190 + 96 + 64 + 150 + 44))
    expect(sum(w)).toBe(1116)
  })

  it('then cuts the other flexible columns before the name goes under its comfort', () => {
    const w = allocateColumnWidths(scans(560), 900, 1440)!
    expect(w.get('name')).toBe(240)
    expect(w.get('type')!).toBeLessThan(150)
    expect(w.get('type')!).toBeGreaterThanOrEqual(96)
  })
})

describe('the row controls are reserved before the other columns are fitted', () => {
  // Measured at 1280 px on the duplicates queue (two buttons, 214 px) and the
  // ready-to-close queue (two buttons, 237 px): held at the actions cap
  // (200 px), the buttons were drawn over the cell before them.
  it('gives a row of decision buttons its whole width when room is short', () => {
    const cols: SizingColumn[] = [
      { id: 'identity', kind: 'name', natural: 6368 },
      { id: 'reason', kind: 'text', natural: 300 },
      { id: 'keep', kind: 'asset', natural: 6684 },
      { id: 'merge', kind: 'text', natural: 700 },
      { id: 'actions', kind: 'actions', natural: 214 },
    ]
    const w = allocateColumnWidths(cols, 954)!
    expect(w.get('actions')).toBe(214)
    // The others gave way: the row still fits its frame.
    expect(sum(w)).toBe(954)
  })

  it('reserves the buttons when the frame is held by whole values', () => {
    const cols: SizingColumn[] = [
      { id: 'select', kind: 'select', fixed: 40 },
      { id: 'finding', kind: 'name', natural: 377 },
      { id: 'severity', kind: 'severity', natural: 64 },
      { id: 'review', kind: 'status', natural: 58 },
      { id: 'method', kind: 'text', natural: 176 },
      { id: 'tool', kind: 'text', natural: 40 },
      { id: 'at', kind: 'datetime-recent', natural: 135 },
      { id: 'actions', kind: 'actions', natural: 237 },
    ]
    const w = allocateColumnWidths(cols, 954)!
    expect(w.get('actions')).toBe(237)
    expect(sum(w)).toBe(954)
  })

  it('holds a decisions column past its kind cap at every width', () => {
    for (const frame of [700, 1200, 2400]) {
      const w = allocateColumnWidths(
        [
          { id: 'name', kind: 'name', natural: 900 },
          { id: 'status', kind: 'status', natural: 120 },
          { id: 'decide', kind: 'decisions', natural: KIND_SIZING.decisions.max + 40 },
        ],
        frame
      )!
      expect(w.get('decide')).toBe(KIND_SIZING.decisions.max + 40)
    }
  })

  it('counts the buttons at their content when choosing columns to drop', () => {
    const actions: SizingColumn = { id: 'actions', kind: 'actions', natural: 237 }
    expect(columnFloor(actions)).toBe(237)
    const out = columnsToDrop(
      [
        { id: 'name', kind: 'name', natural: 200 },
        { id: 'flagged', kind: 'datetime-recent', natural: 140, drop: 1 },
        actions,
      ],
      // Name 240 + 140 + 237 = 617: the buttons' 37 px over the cap drop the date.
      600
    )
    expect(out).toContain('flagged')
  })
})
