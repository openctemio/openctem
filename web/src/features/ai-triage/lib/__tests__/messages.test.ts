import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

import en from '@/lib/i18n/dictionaries/en/findings.json'
import vi from '@/lib/i18n/dictionaries/vi/findings.json'
import { triageFailureMessage } from '../messages'

const said =
  (dict: Record<string, string>) =>
  (key: string, fallback: string, vars?: Record<string, string | number>) =>
    (dict[key] ?? fallback).replace(/\{(\w+)\}/g, (_, name) => String(vars?.[name] ?? ''))

describe('triage failure messages', () => {
  it('names the model the provider does not have, and who changes it', () => {
    for (const dict of [en, vi]) {
      const own = triageFailureMessage(said(dict), 'model_not_available', 'old-model')
      expect(own).toContain('old-model')
      expect(own).toMatch(/Settings > AI|Cài đặt > AI/)
      const platform = triageFailureMessage(said(dict), 'platform_model_not_available', 'old-model')
      expect(platform).toContain('old-model')
      expect(platform).not.toMatch(/Settings|Cài đặt/)
    }
  })

  it('has a text in both languages for every code the API stores', () => {
    const src = fs.readFileSync(
      path.resolve(process.cwd(), '../server/internal/app/aitriage/errors.go'),
      'utf8'
    )
    const codes = [...src.matchAll(/^\tFail\w+\s+= "(\w+)"/gm)].map((m) => m[1])
    expect(codes.length).toBeGreaterThan(20)
    const generic = triageFailureMessage(said(en), 'internal_error')
    for (const code of codes) {
      expect(en, code).toHaveProperty([`findings.aiTriage.failure.${code}`])
      expect(vi, code).toHaveProperty([`findings.aiTriage.failure.${code}`])
      if (code !== 'internal_error')
        expect(triageFailureMessage(said(en), code, 'm'), code).not.toBe(generic)
    }
  })
})
