/**
 * UX-116, UX-372: the page, its button, its dialogs and its toasts call the
 * thing by one name (exception), in English and Vietnamese: never
 * "suppression rule" or a bare "rule" beside "New exception". The only rule
 * left is the scanner's rule ID an exception matches on.
 */
import { describe, expect, it } from 'vitest'
import en from '@/lib/i18n/dictionaries/en/exceptions.json'
import vi from '@/lib/i18n/dictionaries/vi/exceptions.json'
import enConfirm from '@/lib/i18n/dictionaries/en/confirm.json'
import viConfirm from '@/lib/i18n/dictionaries/vi/confirm.json'

const flow = (all: Record<string, string>, extra: Record<string, string>) => [
  ...Object.entries(all),
  ...Object.entries(extra).filter(([k]) => k.startsWith('confirm.suppression.')),
]

describe('exceptions wording', () => {
  it('names the dialog as the button does', () => {
    expect(en['exceptions.form.newTitle']).toBe(en['exceptions.page.newRule'])
    expect(vi['exceptions.form.newTitle']).toBe(vi['exceptions.page.newRule'])
  })
  it('never says suppression rule', () => {
    for (const [, v] of flow(en, enConfirm)) expect(v).not.toMatch(/suppression rule/i)
    for (const [, v] of flow(vi, viConfirm)) expect(v).not.toMatch(/quy tắc loại trừ/i)
  })
  it('says rule only for the scanner rule ID', () => {
    for (const [k, v] of flow(en, enConfirm)) {
      expect(v.replace(/rule ID/gi, ''), k).not.toMatch(/\brules?\b/i)
    }
    for (const [k, v] of flow(vi, viConfirm)) {
      expect(v.replace(/ID quy tắc/gi, ''), k).not.toMatch(/quy tắc/i)
    }
  })
  it('approves and rejects an exception', () => {
    expect(enConfirm['confirm.suppression.approveTitle']).toMatch(/^Approve the exception /)
    expect(enConfirm['confirm.suppression.approved']).toBe('Exception approved.')
    expect(en['exceptions.page.rejectTitle']).toBe('Reject exception')
    expect(en['exceptions.page.rejected']).toBe('Exception rejected')
  })
})
