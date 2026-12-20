import { describe, expect, it } from 'vitest'
import {
  contextEndpoint,
  contextHref,
  MAX_CONTEXT_ASSETS,
  newScanHref,
  parseFrom,
  scanContextFromSearch,
} from '../context-link'

const A = '11111111-1111-4111-8111-111111111111'
const B = '22222222-2222-4222-8222-222222222222'

describe('context links', () => {
  it('parses only known kinds with a UUID id', () => {
    expect(parseFrom(`asset:${A}`)).toEqual({ kind: 'asset', id: A })
    expect(parseFrom(`sensor:${B}`)).toEqual({ kind: 'sensor', id: B })
    for (const bad of [
      null,
      '',
      'asset',
      `user:${A}`,
      'asset:not-a-uuid',
      `asset:${A}/../../admin`,
      'javascript:alert(1)',
      `:${A}`,
    ]) {
      expect(parseFrom(bad)).toBeNull()
    }
  })

  it('builds same-origin back links and API reads', () => {
    expect(contextHref({ kind: 'asset', id: A })).toBe(`/assets/${A}`)
    expect(contextHref({ kind: 'asset_group', id: A })).toBe(`/assets/groups/${A}`)
    expect(contextHref({ kind: 'sensor', id: A })).toBe(`/sensors?sensor=${A}`)
    expect(contextEndpoint({ kind: 'finding', id: A })).toBe(`/api/v1/findings/${A}`)
    for (const kind of ['asset', 'asset_group', 'sensor', 'scan', 'finding'] as const) {
      expect(contextHref({ kind, id: A }).startsWith('/')).toBe(true)
      expect(contextEndpoint({ kind, id: A }).startsWith('/api/v1/')).toBe(true)
    }
  })

  it('carries New scan context: valid ids only, capped, with the way back', () => {
    const href = newScanHref({
      groupId: A,
      from: { kind: 'asset_group', id: A },
    })
    const q = new URLSearchParams(href.split('?')[1])
    expect(href.startsWith('/scans?')).toBe(true)
    expect(q.get('new')).toBe('scan')
    expect(q.get('group')).toBe(A)
    expect(q.get('from')).toBe(`asset_group:${A}`)
    expect(newScanHref({ assetIds: ['x', A], groupId: 'nope' })).toBe(`/scans?new=scan&assets=${A}`)
  })

  it('reads New scan context from an address, dropping what is not an id', () => {
    const many = Array.from(
      { length: MAX_CONTEXT_ASSETS + 5 },
      (_, i) => `00000000-0000-4000-8000-${String(i).padStart(12, '0')}`
    )
    const ctx = scanContextFromSearch(
      new URLSearchParams({ assets: [A, 'bad', A, ...many].join(','), group: 'not-an-id' })
    )
    expect(ctx.assetIds[0]).toBe(A)
    expect(ctx.assetIds).not.toContain('bad')
    expect(ctx.assetIds.length).toBe(MAX_CONTEXT_ASSETS)
    expect(ctx.groupIds).toEqual([])
    expect(scanContextFromSearch(new URLSearchParams({ group: B })).groupIds).toEqual([B])
  })
})
