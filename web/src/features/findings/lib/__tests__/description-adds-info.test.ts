import { describe, expect, it } from 'vitest'

import { descriptionAddsInfo } from '../description-adds-info'

describe('descriptionAddsInfo', () => {
  const title = 'Found a Stripe Access Token, posing a risk of unauthorized access to payments'

  it('is false for the scanner-templated description that repeats the title', () => {
    const description = `A ${title} was detected in the source code. Rotate the key.`
    expect(descriptionAddsInfo(title, description)).toBe(false)
  })

  it('ignores case, punctuation and spacing', () => {
    expect(descriptionAddsInfo('Hardcoded  secret!', 'the hardcoded secret was found')).toBe(false)
  })

  it('is false when the description equals the title or is empty', () => {
    expect(descriptionAddsInfo(title, title)).toBe(false)
    expect(descriptionAddsInfo(title, '')).toBe(false)
    expect(descriptionAddsInfo(title, null)).toBe(false)
  })

  it('is true when the description says something else', () => {
    expect(descriptionAddsInfo(title, 'The token is live and was committed in 2024.')).toBe(true)
    expect(descriptionAddsInfo('', 'Something')).toBe(true)
  })
})
