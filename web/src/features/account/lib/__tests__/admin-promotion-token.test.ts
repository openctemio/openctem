import { afterEach, describe, expect, it } from 'vitest'

import { clearAdminPromotionToken, takeAdminPromotionToken } from '../admin-promotion-token'

const TOKEN = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ'

describe('admin promotion token', () => {
  afterEach(() => {
    clearAdminPromotionToken()
    window.history.replaceState(null, '', '/')
  })

  it('moves the token from the fragment to this tab and removes the fragment', () => {
    window.history.replaceState(null, '', `/admin-promotion#token=${TOKEN}`)
    expect(takeAdminPromotionToken()).toBe(TOKEN)
    expect(window.location.hash).toBe('')
    // After the trip to sign in, the kept token is used.
    expect(takeAdminPromotionToken()).toBe(TOKEN)
  })

  it('refuses a malformed token and keeps nothing', () => {
    window.history.replaceState(null, '', '/admin-promotion#token=<script>')
    expect(takeAdminPromotionToken()).toBeUndefined()
    expect(window.location.hash).toBe('')
    expect(takeAdminPromotionToken()).toBeUndefined()
  })

  it('forgets the token after an answer', () => {
    window.history.replaceState(null, '', `/admin-promotion#token=${TOKEN}`)
    takeAdminPromotionToken()
    clearAdminPromotionToken()
    expect(takeAdminPromotionToken()).toBeUndefined()
  })
})
