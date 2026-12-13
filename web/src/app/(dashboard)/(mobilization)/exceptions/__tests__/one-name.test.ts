/**
 * UX-116: the page, its button and its dialog call the thing by one name
 * (exception), in English and Vietnamese, never "suppression rule" beside
 * "New exception".
 */
import { describe, expect, it } from 'vitest'
import en from '@/lib/i18n/dictionaries/en/exceptions.json'
import vi from '@/lib/i18n/dictionaries/vi/exceptions.json'

describe('exceptions wording', () => {
  it('names the dialog as the button does', () => {
    expect(en['exceptions.form.newTitle']).toBe(en['exceptions.page.newRule'])
    expect(vi['exceptions.form.newTitle']).toBe(vi['exceptions.page.newRule'])
  })
  it('never says suppression rule', () => {
    for (const v of Object.values(en)) expect(v).not.toMatch(/suppression rule/i)
    for (const v of Object.values(vi)) expect(v).not.toMatch(/quy tắc loại trừ/i)
  })
})
