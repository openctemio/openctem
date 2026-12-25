import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { fetcherWithOptions } from '@/lib/api/client'
import { ApiClientError } from '@/lib/api/error-handler'
import { invitationNeedsLink } from '../../lib/invitation-mail-text'
import { followInvitationMail } from '../invitation-mail'

vi.mock('@/lib/api/client', () => ({ fetcherWithOptions: vi.fn() }))
const ask = vi.mocked(fetcherWithOptions)

describe('followInvitationMail', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    ask.mockReset()
  })
  afterEach(() => vi.useRealTimers())

  const follow = (signal = new AbortController().signal) => followInvitationMail('inv1', signal)

  it('asks until the mail server answered', async () => {
    ask.mockResolvedValueOnce({ state: 'sending' }).mockResolvedValueOnce({ state: 'handed_over' })
    const result = follow()
    await vi.advanceTimersByTimeAsync(4000)
    await expect(result).resolves.toEqual({ state: 'handed_over' })
    expect(ask).toHaveBeenCalledTimes(2)
    expect(ask.mock.calls[0][0]).toBe('/api/v1/organization/invitations/inv1/email')
  })

  it('stops after 20 seconds without a result', async () => {
    ask.mockResolvedValue({ state: 'sending' })
    const result = follow()
    await vi.advanceTimersByTimeAsync(60000)
    await expect(result).resolves.toEqual({ state: 'late' })
    expect(ask).toHaveBeenCalledTimes(10)
  })

  it('reads a failed question as not known, never as success', async () => {
    ask.mockRejectedValue(new Error('away'))
    const result = follow()
    await vi.advanceTimersByTimeAsync(2000)
    await expect(result).resolves.toEqual({ state: 'unknown' })
  })

  // After a switch in a second tab the session belongs to another organization,
  // where this invitation does not exist.
  it('reads "not found" after a switch of organization as not known and points to the link', async () => {
    ask.mockRejectedValue(new ApiClientError('Invitation not found', 'NOT_FOUND', 404))
    const result = follow()
    await vi.advanceTimersByTimeAsync(2000)
    const mail = await result
    expect(mail).toEqual({ state: 'unknown' })
    expect(invitationNeedsLink(mail)).toBe(true)
    expect(ask).toHaveBeenCalledTimes(1)
  })

  it('stops asking when the dialog closes', async () => {
    const stop = new AbortController()
    const result = follow(stop.signal)
    stop.abort()
    await vi.advanceTimersByTimeAsync(60000)
    await result
    expect(ask).not.toHaveBeenCalled()
  })
})
