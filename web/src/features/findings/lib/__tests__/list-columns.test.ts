import { describe, expect, it } from 'vitest'
import {
  FINDINGS_DROP_ORDER,
  OPTIONAL_COLUMNS,
  columnsToSave,
  defaultColumns,
  normalizeColumns,
  parseColumnsParam,
  readSavedColumns,
  sameColumns,
  serializeColumns,
  titleTarget,
  visibilityOf,
  visibleFrom,
} from '../list-columns'

describe('default columns', () => {
  it('shows severity, status, due and why beside the locked columns, in every view', () => {
    expect(defaultColumns()).toEqual(['severity', 'status', 'slaStatus', 'why', 'lastChange'])
  })

  it('the asset, signals, scanner and first-seen date start hidden', () => {
    for (const c of ['asset', 'signals', 'source', 'createdAt'])
      expect(defaultColumns()).not.toContain(c)
  })

  it('signals and why can be chosen like any other column', () => {
    expect(OPTIONAL_COLUMNS).toContain('signals')
    expect(OPTIONAL_COLUMNS).toContain('why')
  })
})

describe('a choice saved before signals could be hidden', () => {
  it('still shows signals and does not gain why', () => {
    expect(parseColumnsParam('asset,severity,status')).toEqual([
      'asset',
      'severity',
      'signals',
      'status',
    ])
  })

  it('an empty old choice still shows signals', () => {
    expect(parseColumnsParam('')).toEqual(['signals'])
  })

  it('a new choice that hides signals keeps it hidden', () => {
    const saved = serializeColumns(['severity', 'why'])
    expect(saved.split(',')).toContain('hideSignals')
    expect(parseColumnsParam(saved)).toEqual(['severity', 'why'])
  })

  it('a new choice that shows signals keeps it shown', () => {
    expect(parseColumnsParam(serializeColumns(['signals', 'why']))).toEqual(['signals', 'why'])
  })

  it('a saved view reads the same way as the URL', () => {
    expect(readSavedColumns(['title', 'priorityClass', 'asset', 'status'])).toEqual([
      'asset',
      'signals',
      'status',
    ])
    expect(readSavedColumns(columnsToSave(['status']))).toEqual(['status'])
  })
})

describe('a choice saved before the last change column', () => {
  it('does not gain it', () => {
    expect(readSavedColumns(['title', 'priorityClass', 'severity', 'status'])).not.toContain(
      'lastChange'
    )
    expect(parseColumnsParam('severity,status')).not.toContain('lastChange')
  })
})

describe('narrow frame', () => {
  it('drops the last change first, then signals, why, due and severity', () => {
    const order = Object.entries(FINDINGS_DROP_ORDER)
      .sort((a, b) => a[1] - b[1])
      .map(([id]) => id)
    expect(order).toEqual(['lastChange', 'signals', 'why', 'turn', 'slaStatus', 'severity'])
  })
})

describe('normalizeColumns / parseColumnsParam', () => {
  it('keeps table order and drops anything that is not an optional column', () => {
    expect(normalizeColumns(['status', 'title', 'severity', 'nope', 'priorityClass'])).toEqual([
      'severity',
      'status',
    ])
  })

  it('reads the URL param; absent is undefined; empty is "none"', () => {
    expect(parseColumnsParam(null)).toBeUndefined()
    expect(parseColumnsParam('status,severity,hideSignals')).toEqual(['severity', 'status'])
    expect(parseColumnsParam('hideSignals')).toEqual([])
    expect(parseColumnsParam('title,<script>,hideSignals')).toEqual([])
  })

  it('round-trips', () => {
    const cols = normalizeColumns(['createdAt', 'asset'])
    expect(parseColumnsParam(serializeColumns(cols))).toEqual(cols)
  })
})

describe('sameColumns', () => {
  it('compares sets in table order', () => {
    expect(sameColumns(['status', 'severity'], ['severity', 'status'])).toBe(true)
    expect(sameColumns(['severity'], ['severity', 'status'])).toBe(false)
    expect(sameColumns(['title', 'severity'], ['severity'])).toBe(true)
  })
})

describe('visibility', () => {
  it('turns a list into a visibility map for every optional column', () => {
    const map = visibilityOf(['asset', 'status'])
    expect(Object.keys(map)).toEqual([...OPTIONAL_COLUMNS])
    expect(map).toMatchObject({ asset: true, status: true, severity: false, source: false })
  })

  it('reads it back; a column absent from the map counts as shown', () => {
    expect(
      visibleFrom({
        severity: false,
        asset: true,
        source: false,
        signals: false,
        why: false,
        turn: false,
      })
    ).toEqual(['asset', 'status', 'slaStatus', 'lastChange', 'createdAt'])
  })

  it('round-trips', () => {
    const cols = ['severity', 'slaStatus'] as const
    expect(visibleFrom(visibilityOf(cols))).toEqual([...cols])
  })
})

describe('columnsToSave', () => {
  it('always saves Finding and Priority first', () => {
    expect(columnsToSave(['status', 'asset'])).toEqual([
      'title',
      'priorityClass',
      'asset',
      'status',
      'hideSignals',
    ])
    expect(columnsToSave(['signals'])).toEqual(['title', 'priorityClass', 'signals'])
    expect(columnsToSave([])).toEqual(['title', 'priorityClass', 'hideSignals'])
  })

  it('every saved id is a legal column name for the API', () => {
    for (const id of columnsToSave([...OPTIONAL_COLUMNS]))
      expect(id).toMatch(/^[A-Za-z0-9_]{1,64}$/)
  })
})

describe('the line under the title', () => {
  const location = {
    asset: 'git.example.com/acme/api',
    detail: 'src/db/query.go:42',
    full: 'git.example.com/acme/api, src/db/query.go:42',
  }

  it('names the asset, then the place in it, when the Asset column is hidden', () => {
    expect(titleTarget(location, ['severity', 'status'])).toBe(
      'git.example.com/acme/api, src/db/query.go:42'
    )
  })

  it('is not repeated when the Asset column is shown', () => {
    expect(titleTarget(location, ['asset', 'status'])).toBe('')
  })

  it('is empty when the finding has no location', () => {
    expect(titleTarget(undefined, [])).toBe('')
  })
})
