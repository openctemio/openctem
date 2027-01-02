/**
 * An expiring or expired domain on the attack surface pages, in words, in
 * English and Vietnamese (server/docs/specs/easm-domain-expiry.md).
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { SWRConfig } from 'swr'

const api = vi.hoisted(() => ({ get: vi.fn() }))
vi.mock('@/lib/api/client', () => api)
vi.mock('@/lib/permissions', async (orig) => {
  const actual = await orig<typeof import('@/lib/permissions')>()
  return { ...actual, usePermissions: () => ({ can: () => true }) }
})

import { detailLabel } from '@/features/exposures/lib/detail-labels'
import { exposureSummaryText } from '@/features/exposures/lib/summary'
import type { ExposureEvent } from '@/lib/api/exposure-types'
import en from '@/lib/i18n/dictionaries/en/exposures.json'
import viTexts from '@/lib/i18n/dictionaries/vi/exposures.json'
import { exposureTypeLabel } from '../easm-overview'

const { EASMChanges } = await import('../easm-changes')

const latest = {
  id: 'd1',
  kind: 'domain_expiring',
  at: '2026-10-10T00:00:00Z',
  asset_name: 'example.com',
  asset_id: '0198f0e2-0000-7000-8000-0000000000d1',
  severity: 'high',
  new: 'example.com expires on 2026-10-13',
  exposure_id: 'd1',
}

beforeEach(() => {
  api.get.mockReset().mockResolvedValue({
    from: '2026-10-04T00:00:00Z',
    to: '2026-10-11T00:00:00Z',
    total: 1,
    counts: { domain_expiring: 1 },
    items: [],
    groups: [
      {
        key: { kind: 'domain_expiring', detail: 'domain_expiring', asset_id: latest.asset_id },
        count: 1,
        latest,
      },
    ],
  })
  window.history.replaceState(null, '', '/attack-surface/changes?kind=domain_expiring')
})

describe('domain expiry on the attack surface pages', () => {
  it('names the change and can be filtered by it', async () => {
    render(
      <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
        <EASMChanges />
      </SWRConfig>
    )
    expect((await screen.findAllByText('Domain expiring or expired')).length).toBeGreaterThan(0)
    expect(screen.queryByText('Other change')).toBeNull()
    // The rows are asked for first; the totals (whatever the filter) after.
    const url = api.get.mock.calls[0][0] as string
    expect(new URL(url, 'http://x').searchParams.get('kind')).toBe('domain_expiring')
  })

  it('labels both types on the overview', () => {
    expect(exposureTypeLabel('domain_expiring')).toBe('Domain expiring')
    expect(exposureTypeLabel('domain_expired')).toBe('Domain expired')
  })

  it('does not call the date of a domain being released an expiry date', () => {
    expect(detailLabel('registry_date')).toBe('Date the registry shows')
  })

  it.each([
    ['domain_expiring', undefined],
    ['domain_expiring', 'passed'],
    ['domain_expired', undefined],
    ['domain_expired', 'unregistered'],
  ] as const)('says what to do in both languages for %s %s', (event_type, variant) => {
    const e = {
      event_type,
      summary: { text: 'fallback', variant, args: {} },
    } as Pick<ExposureEvent, 'event_type' | 'summary'>
    const say = (dict: Record<string, string>) =>
      exposureSummaryText(e, (key, fallback, vars) =>
        (dict[key] ?? fallback).replace(/\{(\w+)\}/g, (_, k) => String(vars?.[k]))
      )
    for (const text of [say(en), say(viTexts)]) {
      expect(text).not.toBe('fallback')
      expect(text).not.toMatch(/[{}]/)
    }
    expect(say(viTexts)).not.toBe(say(en))
  })
})
