import { describe, it, expect } from 'vitest'
import { leakSourceOf, mapCredentialToAsset } from './mapper'

describe('mapCredentialToAsset risk counts', () => {
  it.each(['critical', 'high', 'medium', 'low', 'info'])(
    'puts the one finding in the %s bucket',
    (severity) => {
      const row = mapCredentialToAsset({ id: 'c1', severity })
      expect(row.findingCount).toBe(1)
      expect(row.findingSeverityCounts).toEqual({ [severity]: 1 })
    }
  )

  it('leaves the breakdown empty when the severity is absent', () => {
    expect(mapCredentialToAsset({ id: 'c1' }).findingSeverityCounts).toEqual({})
  })
})

describe('leakSourceOf', () => {
  it('reads the kind and the name the API says apart', () => {
    expect(
      leakSourceOf({
        source: 'data_breach - A - B',
        source_type: 'data_breach',
        source_name: 'A - B',
      })
    ).toEqual({ kind: 'data_breach', name: 'A - B' })
  })

  it('splits the one text of an older server, so a named source is not "Other"', () => {
    expect(leakSourceOf({ source: 'data_breach - Example breach' })).toEqual({
      kind: 'data_breach',
      name: 'Example breach',
    })
    expect(leakSourceOf({ source: 'paste_site' })).toEqual({ kind: 'paste_site', name: '' })
    expect(leakSourceOf({})).toEqual({ kind: '', name: '' })
  })
})
