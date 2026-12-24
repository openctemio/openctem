import { describe, expect, it } from 'vitest'
import { parseListQuery, writeListQuery } from '../url-filters'

const parse = (qs: string) => parseListQuery(new URLSearchParams(qs))

describe('emerging-threat list filters in the URL', () => {
  it('an empty query is the default view: what affects you, page 1', () => {
    expect(parse('')).toEqual({
      view: 'affected',
      level: undefined,
      state: undefined,
      internetOnly: false,
      kevOnly: false,
      search: '',
      page: 1,
      perPage: 25,
    })
  })

  it('reads every filter with the list API names', () => {
    expect(
      parse(
        'view=closed&level=immediate&state=resolved&exposure=internet&kev=true&search=CVE-1&page=4&per_page=50'
      )
    ).toEqual({
      view: 'closed',
      level: 'immediate',
      state: 'resolved',
      internetOnly: true,
      kevOnly: true,
      search: 'CVE-1',
      page: 4,
      perPage: 50,
    })
  })

  it('links from before the tabs open the tab that holds their threats', () => {
    expect(parse('state=resolved')).toMatchObject({ view: 'closed', state: 'resolved' })
    expect(parse('state=not_affected')).toMatchObject({ view: 'closed', state: 'not_affected' })
    expect(parse('tier=possible')).toMatchObject({ view: 'unsure' })
    expect(parse('level=immediate&state=open')).toMatchObject({
      view: 'affected',
      level: 'immediate',
      state: undefined,
    })
    expect(parse('state=all&tier=confirmed')).toMatchObject({ view: 'affected', state: undefined })
  })

  it('values the API would refuse fall back to the default', () => {
    expect(
      parse('view=mine&level=urgent&state=closed&exposure=yes&page=0&per_page=1000')
    ).toMatchObject({
      view: 'affected',
      level: undefined,
      state: undefined,
      internetOnly: false,
      page: 1,
      perPage: 25,
    })
    // A state the tab does not hold.
    expect(parse('view=closed&state=new')).toMatchObject({ view: 'closed', state: undefined })
    expect(parse('view=affected&state=resolved')).toMatchObject({
      view: 'affected',
      state: undefined,
    })
    expect(parse('page=2.5&per_page=1e2')).toMatchObject({ page: 1, perPage: 25 })
    expect(parse('page=0x10')).toMatchObject({ page: 1 })
  })

  it('writes only non-default values and keeps other parameters', () => {
    const base = new URLSearchParams('keep=1&level=listed&tier=possible&page=9')
    expect(writeListQuery(base, parse('')).toString()).toBe('keep=1')
    expect(
      writeListQuery(base, {
        view: 'unsure',
        level: 'immediate',
        state: 'new',
        internetOnly: true,
        kevOnly: true,
        search: 'log4j',
        page: 2,
        perPage: 50,
      }).toString()
    ).toBe(
      'keep=1&view=unsure&level=immediate&state=new&exposure=internet&kev=true&search=log4j&page=2&per_page=50'
    )
  })

  it('round-trips', () => {
    const qs = 'view=unsure&level=immediate&state=new&exposure=internet&search=a+b&page=3'
    expect(writeListQuery(new URLSearchParams(), parse(qs)).toString()).toBe(qs)
  })
})
