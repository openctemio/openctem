import { describe, expect, it } from 'vitest'
import { en, vi } from '@/lib/i18n/dictionaries'
import { KNOWN_TOOLS, toolDisplayLabel } from '../tool-display-name'

const tIn = (dict: Record<string, string>) => (key: string, fallback?: string) =>
  dict[key] ?? fallback ?? key

describe('toolDisplayLabel', () => {
  it('shows the display name of a known id, never the id', () => {
    expect(toolDisplayLabel('tenable_sc', tIn(en))).toBe('Tenable Security Center')
    expect(toolDisplayLabel('osv-scanner', tIn(en))).toBe('OSV Scanner')
  })

  it('speaks Vietnamese where a name is descriptive', () => {
    expect(toolDisplayLabel('rdap', tIn(vi))).toBe('Tra cứu RDAP')
    expect(toolDisplayLabel('rdap', tIn(en))).toBe('RDAP lookup')
  })

  it('spells out an id the catalog does not know, and leaves a name as it is', () => {
    expect(toolDisplayLabel('my_new_scanner', tIn(en))).toBe('My new scanner')
    expect(toolDisplayLabel('Tenable.sc', tIn(en))).toBe('Tenable.sc')
    expect(toolDisplayLabel(undefined, tIn(en))).toBe('')
  })

  it('has every known tool in both catalogs', () => {
    for (const id of Object.keys(KNOWN_TOOLS)) {
      expect(en[`toolNames.${id}`], id).toBeTruthy()
      expect(vi[`toolNames.${id}`], id).toBeTruthy()
    }
  })
})
