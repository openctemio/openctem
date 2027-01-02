import { describe, expect, it } from 'vitest'

import { distinctHostname } from '../sensor-cells'

describe('distinctHostname', () => {
  it('is null when missing, blank or equal to the name', () => {
    expect(distinctHostname({ name: 'a', hostname: undefined })).toBeNull()
    expect(distinctHostname({ name: 'a', hostname: '  ' })).toBeNull()
    expect(distinctHostname({ name: 'a', hostname: 'A' })).toBeNull()
    expect(distinctHostname({ name: 'a', hostname: 'b' })).toBe('b')
  })
})
