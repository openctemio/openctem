import { describe, expect, it } from 'vitest'
import { intersectMembers } from '../use-bulk-assignable-members'

const m = (id: string) => ({ user_id: id, name: id, role: 'member' })

describe('intersectMembers', () => {
  it('lists only the people every selected finding allows', () => {
    expect(
      intersectMembers([
        [m('a'), m('b'), m('c')],
        [m('c'), m('a')],
        [m('a'), m('c'), m('d')],
      ]).map((x) => x.user_id)
    ).toEqual(['a', 'c'])
  })
  it('a person who cannot read one finding is not offered', () => {
    expect(intersectMembers([[m('a'), m('b')], [m('a')]]).map((x) => x.user_id)).toEqual(['a'])
  })
  it('nothing selected lists nobody', () => {
    expect(intersectMembers([])).toEqual([])
  })
})
