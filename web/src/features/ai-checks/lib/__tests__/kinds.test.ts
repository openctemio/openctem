import { describe, it, expect } from 'vitest'

import { leftOutLabel } from '../kinds'

const t = ((_key: string, fallback: string) => fallback) as Parameters<typeof leftOutLabel>[0]

describe('leftOutLabel', () => {
  it.each([
    ['already_with_ai', 'already with AI'],
    ['answered_since', 'answered after this work was prepared'],
  ])('says why it is not asked again (%s)', (reason, words) => {
    expect(leftOutLabel(t, reason)).toBe(words)
  })
})
