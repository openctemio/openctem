/**
 * Taking back an approval request has one verb: Withdraw ("Rút lại").
 * My work said "Withdraw", the finding page and the approvals queue "Cancel
 * request", and the toast "Approval request canceled": three names for one
 * act. "Cancel" stays the word for leaving a dialog and for stopping a run.
 */
import { describe, it, expect } from 'vitest'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'

const DICT = join(__dirname, '..', 'dictionaries')

function offenders(lang: string, pattern: RegExp, allow: RegExp): string[] {
  return readdirSync(join(DICT, lang))
    .filter((file) => file.endsWith('.json'))
    .flatMap((file) =>
      Object.entries(
        JSON.parse(readFileSync(join(DICT, lang, file), 'utf8')) as Record<string, string>
      )
        .filter(([key, value]) => pattern.test(value) && !allow.test(key))
        .map(([key, value]) => `${key}: ${value}`)
    )
}

describe('withdrawing a request is one verb', () => {
  it('en: no "cancel ... request" or "request canceled"', () => {
    expect(
      offenders(
        'en',
        /\bcancel\w* (?:this |your |the )?(?:approval )?request\b|\brequests? cancel/i,
        /^$/
      )
    ).toEqual([])
  })

  it('vi: no "hủy yêu cầu" except deleting an account, which is cancelled, not withdrawn', () => {
    expect(
      offenders('vi', /hủy yêu cầu/i, /^auditLog\.action\.account\.deletion_canceled$/)
    ).toEqual([])
  })
})
