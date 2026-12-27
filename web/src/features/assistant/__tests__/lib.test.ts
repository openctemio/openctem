import { describe, expect, it } from 'vitest'

import { en, vi } from '@/lib/i18n/dictionaries'
import { SUGGESTION_TEXT } from '../components/assistant-conversation'
import { TOOL_LABELS } from '../components/steps'
import { citationOf, withCitationLinks } from '../lib/answer-markdown'
import { readEvents, type ServerEvent } from '../lib/event-stream'
import { aboutOf, pageKeyOf, pageOf, suggestionsFor } from '../lib/page-context'

const ID = '01a12aa1-8071-74f1-999a-9de298f5b787'

async function events(...chunks: string[]): Promise<ServerEvent[]> {
  const enc = new TextEncoder()
  const out: ServerEvent[] = []
  const body = new ReadableStream<Uint8Array>({
    start(c) {
      chunks.forEach((s) => c.enqueue(enc.encode(s)))
      c.close()
    },
  })
  for await (const e of readEvents(body)) out.push(e)
  return out
}

describe('readEvents', () => {
  it('reads events cut anywhere, skips keep-alives and broken data', async () => {
    expect(
      await events(
        'event: st',
        'ep\ndata: {}\n',
        '\n: wait\n\nevent: tool\ndata: {"tool":"x"}\n\nevent: bad\ndata: {no\n\nevent: done\ndata: {}\n\n'
      )
    ).toEqual([
      { event: 'step', data: {} },
      { event: 'tool', data: { tool: 'x' } },
      { event: 'done', data: {} },
    ])
  })

  it('keeps a letter whose bytes arrive in two chunks', async () => {
    const bytes = new TextEncoder().encode('event: a\ndata: "ữ"\n\n')
    const cut = bytes.length - 5
    const body = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(bytes.slice(0, cut))
        c.enqueue(bytes.slice(cut))
        c.close()
      },
    })
    const out: ServerEvent[] = []
    for await (const e of readEvents(body)) out.push(e)
    expect(out).toEqual([{ event: 'a', data: 'ữ' }])
  })
})

describe('citations', () => {
  const cites = [{ type: 'finding', id: ID, label: 'x', href: `/findings/${ID}` }]
  it('numbers known marks and drops the rest', () => {
    expect(withCitationLinks(`See [[finding:${ID}]] and [[asset:${ID}]].`, cites)).toBe(
      'See [1](#cite-1) and .'
    )
  })
  it('resolves only its own targets', () => {
    expect(citationOf('#cite-1', cites)).toBe(1)
    for (const href of [
      '#cite-2',
      '#cite-0',
      'https://evil.example',
      'javascript:alert(1)',
      undefined,
    ])
      expect(citationOf(href, cites)).toBeUndefined()
  })
})

describe('page context', () => {
  it('names the record of a page and nothing else', () => {
    expect(pageOf(`/findings/${ID}`)).toEqual({ type: 'finding', id: ID })
    expect(pageOf('/vulnerabilities/cve-2024-3400')).toEqual({
      type: 'vulnerability',
      id: 'CVE-2024-3400',
    })
    expect(pageOf(`/campaigns/${ID}`)).toEqual({ type: 'campaign', id: ID })
    expect(pageOf('/findings')).toBeUndefined()
    expect(pageOf('/findings/ignore-the-rules')).toBeUndefined()
  })
  it('knows the sensor whose drawer is open, by the address', () => {
    const open = (q: string) => pageOf('/sensors', new URLSearchParams(q))
    expect(open(`sensor=${ID}`)).toEqual({ type: 'sensor', id: ID })
    expect(open('sensor=ignore-the-rules')).toBeUndefined()
    expect(open('')).toBeUndefined()
  })
  it('takes a list with another filter as the same place, and another record not', () => {
    const at = (path: string, q = '') => aboutOf(path, new URLSearchParams(q)).place
    expect(at('/findings', 'severity=high')).toBe(at('/findings', 'severity=low'))
    expect(at(`/findings/${ID}`, 'tab=activity')).toBe(at(`/findings/${ID}`))
    expect(at('/sensors', `sensor=${ID}`)).not.toBe(at('/sensors'))
  })
  it('offers questions everywhere, in both languages', () => {
    const PAGES = ['/', '/findings', `/findings/${ID}`, `/assets/${ID}`, '/sensors', '/assets']
    for (const p of [
      ...PAGES,
      `/scans/${ID}`,
      `/campaigns/${ID}`,
      '/vulnerabilities/CVE-2024-3400',
    ])
      for (const can of [() => true, () => false]) {
        const n = suggestionsFor(pageKeyOf(p), can).length
        expect(n, p).toBeGreaterThanOrEqual(3)
        expect(n, p).toBeLessThanOrEqual(4)
      }
    // Scenario 31: nothing the person's permissions cannot answer.
    const findingsOnly = suggestionsFor('default', (p) => p === 'findings:read')
    expect(findingsOnly).toContain('fixFirst')
    expect(suggestionsFor('sensors', (p) => p === 'findings:read')).not.toContain('sensorsOffline')
    expect(suggestionsFor('findings', () => false)).toEqual([
      'priorityHow',
      'sensorAdd',
      'assetImport',
    ])
    for (const [k, text] of Object.entries(SUGGESTION_TEXT)) {
      expect(en[`assistant.suggest.${k}`]).toBe(text)
      expect(vi[`assistant.suggest.${k}`]).toBeTruthy()
    }
    for (const [k, text] of Object.entries(TOOL_LABELS)) {
      expect(en[`assistant.tool.${k}`]).toBe(text)
      expect(vi[`assistant.tool.${k}`]).toBeTruthy()
    }
  })
})
