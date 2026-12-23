import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import type { ExposureStateHistory } from '@/lib/api/exposure-types'
import en from '@/lib/i18n/dictionaries/en/exposures.json'
import vi from '@/lib/i18n/dictionaries/vi/exposures.json'
import { DUE_SOON_NOTE, exposureHistoryItems } from '../history'

const say = (dict: Record<string, string>) => (k: string, f: string, v?: object) =>
  (dict[k] ?? f).replace(/\{(\w+)\}/g, (_, n) => String((v as Record<string, string>)?.[n]))

const row = (over: Partial<ExposureStateHistory>) =>
  ({
    id: 'h1',
    created_at: '2027-03-01T00:00:00Z',
    previous_state: 'active',
    new_state: 'active',
    ...over,
  }) as ExposureStateHistory

describe('exposure history', () => {
  it('says that an alert was sent, in both languages, once', () => {
    const rows = [row({ reason: DUE_SOON_NOTE })]
    const [e] = exposureHistoryItems(rows, say(en))
    expect(e).toMatchObject({
      summary: 'Alert sent: 7 days or less left',
      actor: { kind: 'system' },
    })
    expect((e as { detail?: string }).detail).toBeUndefined()
    expect(exposureHistoryItems(rows, say(vi))[0]).toMatchObject({
      summary: 'Đã gửi cảnh báo: còn 7 ngày hoặc ít hơn',
    })
  })

  it('uses the text the server writes', () => {
    const src = readFileSync(
      resolve(
        __dirname,
        '../../../../../../server/internal/infra/postgres/easm_alert_repository.go'
      ),
      'utf8'
    )
    expect(src).toContain(`const dueSoonNote = "${DUE_SOON_NOTE}"`)
  })

  it('shows another entry that keeps the state by its own words', () => {
    const [e] = exposureHistoryItems([row({ reason: 'Moved with its asset' })], say(en))
    expect(e).toMatchObject({ summary: 'Moved with its asset' })
    expect((e as { detail?: string }).detail).toBeUndefined()
  })

  it('still shows a change of state with its reason', () => {
    const [e] = exposureHistoryItems([row({ new_state: 'accepted', reason: 'Planned' })], say(en))
    expect((e as { summary: string }).summary).toMatch(/^changed state .+ → .+$/)
    expect(e).toMatchObject({ detail: '“Planned”' })
  })
})
