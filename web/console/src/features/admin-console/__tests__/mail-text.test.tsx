import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it, vi } from 'vitest'
import { render } from '@testing-library/react'
import en from '@/lib/i18n/dictionaries/en/admin.json'
import vn from '@/lib/i18n/dictionaries/vi/admin.json'
import { MailText } from '../components/mail-text'

const mail = vi.hoisted(() => ({ data: undefined as { enabled: boolean } | undefined }))
vi.mock('../api/use-email-settings', () => ({ useEmailSettings: () => ({ data: mail.data }) }))

const files = (dir: string): string[] =>
  readdirSync(dir).flatMap((f) => {
    const p = join(dir, f)
    if (statSync(p).isDirectory()) return f === '__tests__' ? [] : files(p)
    return p.endsWith('.tsx') ? [p] : []
  })

describe('MailText', () => {
  const text = (enabled?: boolean) => {
    mail.data = enabled === undefined ? undefined : { enabled }
    return render(<MailText k="admin.anomaly.confirmDesc" />).container.textContent
  }

  it('promises an email only while the platform may send one', () => {
    expect(text(true)).toMatch(/the other administrators are emailed/)
    expect(text(undefined)).toMatch(/the other administrators are emailed/)
    expect(text(false)).toBe('The change is recorded in the admin audit log.')
  })

  it('has a form without the promise for every text it is used with', () => {
    const src = files(join(__dirname, '../../..'))
      .map((f) => readFileSync(f, 'utf8'))
      .join('\n')
    const keys = [...src.matchAll(/<MailText\s+k="([^"]+)"/g)].map((m) => m[1])
    for (const area of ['internalZones', 'proof'])
      keys.push(`admin.${area}.confirmOnDesc`, `admin.${area}.confirmOffDesc`)
    expect(keys.length).toBeGreaterThan(15)
    for (const k of keys) {
      for (const dict of [en, vn] as Record<string, string>[]) {
        expect(dict[k], k).toBeTruthy()
        expect(dict[`${k}NoEmail`], k).toBeTruthy()
      }
      expect((en as Record<string, string>)[`${k}NoEmail`]).not.toMatch(
        /administrators? (is|are) (emailed|told)|owners are emailed/
      )
    }
  })
})
