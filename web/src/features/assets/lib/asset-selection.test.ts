import { describe, expect, it } from 'vitest'
import {
  draftToSelection,
  isSelectionDomain,
  isSelectionRange,
  sameSelection,
  selectionReadsTags,
  selectionToDraft,
  type AssetSelectionDocument,
  type SelectionDraft,
} from './asset-selection'

const leaf = (field: string, value: string[], op = 'in') => ({ field, op, value })

describe('asset selection', () => {
  it('writes every condition as required and every exception as left out', () => {
    const draft: SelectionDraft = {
      include: [
        { field: 'tag', values: ['env:prod'] },
        { field: 'type', values: ['domain', 'ip_address'] },
        { field: 'owner', values: [] },
      ],
      except: [{ field: 'tag', values: ['retired'] }],
    }
    const doc = draftToSelection(draft)
    expect(doc).toEqual({
      v: 1,
      filter: {
        all: [
          leaf('tag', ['env:prod']),
          leaf('type', ['domain', 'ip_address']),
          { not: leaf('tag', ['retired']) },
        ],
      },
    })
    expect(selectionToDraft(doc)).toEqual({
      include: draft.include.slice(0, 2),
      except: draft.except,
    })
  })

  it('has no document without a condition', () => {
    expect(draftToSelection({ include: [{ field: 'tag', values: [] }], except: [] })).toBeNull()
    expect(selectionToDraft(null)).toEqual({ include: [], except: [] })
  })

  it('keeps one condition flat and reads not_in as an exception', () => {
    expect(
      draftToSelection({ include: [{ field: 'ip', values: ['10.0.0.0/8'] }], except: [] })
    ).toEqual({
      v: 1,
      filter: leaf('ip', ['10.0.0.0/8']),
    })
    expect(selectionToDraft({ v: 1, filter: leaf('tag', ['x'], 'not_in') })).toEqual({
      include: [],
      except: [{ field: 'tag', values: ['x'] }],
    })
  })

  it.each([
    ['an either-or', { any: [leaf('tag', ['a']), leaf('type', ['b'])] }],
    ['a field it does not offer', leaf('provider', ['aws'])],
    ['one field twice', { all: [leaf('tag', ['a']), leaf('tag', ['b'])] }],
    ['a nested group', { all: [{ all: [leaf('tag', ['a'])] }] }],
    ['another operator', { field: 'name', op: 'contains', value: 'x' }],
    ['a double not', { not: { not: leaf('tag', ['a']) } }],
    ['keys next to all', { all: [leaf('tag', ['a'])], any: [] }],
  ])('does not pretend to show %s', (_name, filter) => {
    expect(selectionToDraft({ v: 1, filter } as AssetSelectionDocument)).toBeNull()
  })

  it('compares by content and knows a rule that reads tags', () => {
    const a = { v: 1, filter: { field: 'tag', op: 'in', value: ['x'] } } as AssetSelectionDocument
    const b = { filter: { value: ['x'], op: 'in', field: 'tag' }, v: 1 } as AssetSelectionDocument
    expect(sameSelection(a, b)).toBe(true)
    expect(sameSelection(a, null)).toBe(false)
    expect(sameSelection(null, undefined)).toBe(true)
    expect(selectionReadsTags(a)).toBe(true)
    expect(selectionReadsTags({ v: 1, filter: leaf('type', ['tag']) })).toBe(false)
  })

  it('takes names and ranges, not text', () => {
    for (const ok of ['example.com', 'a.example.co.uk'])
      expect(isSelectionDomain(ok), ok).toBe(true)
    for (const bad of ['example', '*.example.com', '10.0.0.1', 'https://a.com', 'a b.com', '']) {
      expect(isSelectionDomain(bad), bad).toBe(false)
    }
    for (const ok of ['192.0.2.1', '10.0.0.0/8', '2001:db8::/32', '::1']) {
      expect(isSelectionRange(ok), ok).toBe(true)
    }
    for (const bad of ['300.0.0.1', '10.0.0.0/33', '10.0.0.0/8/1', 'example.com', 'abc', '']) {
      expect(isSelectionRange(bad), bad).toBe(false)
    }
  })
})
