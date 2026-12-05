import { describe, expect, it } from 'vitest'

import { bodyAfterTitle, repeatsText } from '../repeated-text'

describe('bodyAfterTitle', () => {
  it('drops a body equal to its title', () => {
    expect(bodyAfterTitle('Access revoked', 'Access revoked.')).toBe('')
    expect(bodyAfterTitle('Report truncated', '  report truncated ')).toBe('')
  })

  it('keeps only what a body adds after repeating its title', () => {
    expect(
      bodyAfterTitle('Access revoked', 'Access revoked. The sensor can no longer connect.')
    ).toBe('The sensor can no longer connect.')
    expect(
      bodyAfterTitle(
        'Derived from the heartbeat',
        'Derived from the heartbeat. Upgrade the sensor (>= v0.10.0) for the full check list.'
      )
    ).toBe('Upgrade the sensor (>= v0.10.0) for the full check list.')
    expect(bodyAfterTitle('Heartbeat late', 'Heartbeat late: last seen 4 minutes ago')).toBe(
      'Last seen 4 minutes ago'
    )
  })

  it('leaves a body that only shares its first words', () => {
    expect(bodyAfterTitle('Access', 'Access revoked for good.')).toBe('Access revoked for good.')
    expect(bodyAfterTitle('Disabled', 'An admin disabled it.')).toBe('An admin disabled it.')
    expect(bodyAfterTitle('', 'Any text')).toBe('Any text')
  })
})

describe('repeatsText', () => {
  it('is true when the primary line already says the secondary', () => {
    expect(repeatsText('Mobile banking app 2026 - final report', 'Mobile banking app 2026')).toBe(
      true
    )
    expect(repeatsText('auditor@example.com', 'auditor@example.com')).toBe(true)
    expect(repeatsText('Anything', '')).toBe(true)
  })

  it('is false when the secondary line adds something', () => {
    expect(repeatsText('Final report', 'Mobile banking app 2026')).toBe(false)
    expect(repeatsText('Eve Lindqvist', 'eve.pentester@example.com')).toBe(false)
  })
})
