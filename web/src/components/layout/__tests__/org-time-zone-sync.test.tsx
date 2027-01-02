import { render, waitFor } from '@testing-library/react'
import { SWRConfig } from 'swr'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { OrgTimeZoneSync } from '../org-time-zone-sync'
import { ORG_TIME_ZONE_KEY, seedSessionCache } from '@/context/bootstrap-session'
import { getOrgTimeZone, setOrgTimeZone } from '@/features/sla/lib/org-time-zone'
import { mutate } from '@/lib/swr-mutate'

const get = vi.fn()
vi.mock('@/lib/api/client', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api/client')>()),
  get: (...args: unknown[]) => get(...args),
}))

const clear = () => seedSessionCache({})

describe('OrgTimeZoneSync', () => {
  beforeEach(async () => {
    await clear()
    setOrgTimeZone(undefined)
    get.mockReset()
  })
  afterEach(clear)

  // The default cache, which seedSessionCache writes outside the dashboard.
  const mount = () =>
    render(
      <SWRConfig value={{}}>
        <OrgTimeZoneSync />
      </SWRConfig>
    )

  it("takes the organization's time zone from the bootstrap, without a request", async () => {
    await seedSessionCache({ time_zone: 'Asia/Ho_Chi_Minh' })
    mount()
    await waitFor(() => expect(getOrgTimeZone()).toBe('Asia/Ho_Chi_Minh'))
    expect(get).not.toHaveBeenCalled()
  })

  it('follows a saved time zone and another organization at once', async () => {
    await seedSessionCache({ time_zone: 'Europe/Berlin' })
    mount()
    await waitFor(() => expect(getOrgTimeZone()).toBe('Europe/Berlin'))
    // Settings saved.
    await mutate(ORG_TIME_ZONE_KEY, 'America/New_York', { revalidate: false })
    await waitFor(() => expect(getOrgTimeZone()).toBe('America/New_York'))
    // The next organization's bootstrap.
    await seedSessionCache({ time_zone: 'UTC' })
    await waitFor(() => expect(getOrgTimeZone()).toBe('UTC'))
    expect(get).not.toHaveBeenCalled()
  })
})
