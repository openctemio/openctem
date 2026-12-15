import { beforeEach, describe, expect, it } from 'vitest'

import {
  lastOpenedFirst,
  readLastOrganization,
  rememberLastOrganization,
} from './last-organization'

const list = [{ id: 'a' }, { id: 'b' }, { id: 'c' }]

describe('last opened organization', () => {
  beforeEach(() => window.localStorage.setItem('tenant.lastOpened', ''))

  it('remembers the id in this browser only', () => {
    expect(readLastOrganization()).toBe('')
    rememberLastOrganization('b')
    expect(readLastOrganization()).toBe('b')
  })

  it('puts the last opened organization first and keeps the order of the rest', () => {
    expect(lastOpenedFirst(list, 'c').map((t) => t.id)).toEqual(['c', 'a', 'b'])
    expect(lastOpenedFirst(list, 'a')).toBe(list)
  })

  it('an id that is not in this person’s list changes nothing', () => {
    expect(lastOpenedFirst(list, 'someone-else')).toBe(list)
    expect(lastOpenedFirst(list, null)).toBe(list)
    expect(lastOpenedFirst(list, '')).toBe(list)
  })
})
