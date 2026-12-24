import { describe, expect, it } from 'vitest'

import {
  changedOptions,
  connectionDraft,
  headersPatch,
  requestAddress,
  validDraft,
} from '../ai-connection'

describe('AI connection', () => {
  it('shows the one address the server calls, whatever form was pasted', () => {
    for (const base of ['', '/v1', '/v1/', '/v1/messages']) {
      expect(requestAddress('anthropic_compatible', `https://gw.example.com${base}`)).toBe(
        'https://gw.example.com/v1/messages'
      )
    }
    for (const base of ['/v1', '/v1/', '/v1/chat/completions']) {
      expect(requestAddress('openai_compatible', `https://gw.example.com${base}`)).toBe(
        'https://gw.example.com/v1/chat/completions'
      )
    }
    for (const base of ['/v1', '/v1/', '/v1/responses']) {
      expect(requestAddress('openai_responses', `https://gw.example.com${base}`)).toBe(
        'https://gw.example.com/v1/responses'
      )
    }
    for (const base of [
      '',
      '/v1beta',
      '/v1beta/',
      '/v1beta/models',
      '/v1beta/models/x:generateContent',
    ]) {
      expect(
        requestAddress('gemini_compatible', `https://gw.example.com${base}`, '@v/fast:1')
      ).toBe('https://gw.example.com/v1beta/models/@v%2Ffast:1:generateContent')
    }
    expect(requestAddress('gemini_compatible', 'https://gw.example.com/g/v1')).toBe(
      'https://gw.example.com/g/v1/models/…:generateContent'
    )
    expect(
      requestAddress('gemini_compatible', 'https://gw.example.com/v1/publishers/google', 'm')
    ).toBe('https://gw.example.com/v1/publishers/google/models/m:generateContent')
    expect(requestAddress('openai_compatible', 'gw')).toBe('')
    expect(requestAddress('claude', 'https://gw.example.com')).toBe('')
  })

  it('finds what changed; an older server without the fields counts as not chosen', () => {
    const saved = { max_parallel: 4 }
    const draft = connectionDraft(saved)
    expect(changedOptions(draft, saved, 'openai_compatible')).toEqual({})
    expect(changedOptions({ ...draft, parallel: '', signIn: 'Api-Key' }, saved, 'openai')).toEqual({
      max_parallel: 0,
    })
    expect(changedOptions({ ...draft, signIn: 'Api-Key' }, saved, 'openai_compatible')).toEqual({
      sign_in: 'api-key',
    })
  })

  it('sends extra headers only when they were edited', () => {
    const draft = connectionDraft({})
    expect(headersPatch(draft, 'openai_compatible')).toEqual({})
    const edited = { ...draft, headers: [{ name: ' X-Route ', value: ' a b ' }] }
    expect(headersPatch(edited, 'openai_compatible')).toEqual({ headers: { 'x-route': 'a b' } })
    expect(headersPatch(edited, 'openai')).toEqual({})
    expect(headersPatch({ ...draft, headers: [] }, 'openai_compatible')).toEqual({ headers: {} })
    const row = { name: 'x-a', value: 'b' }
    expect(validDraft({ ...draft, headers: [row] })).toBe(true)
    for (const bad of [
      [{ name: '', value: 'b' }],
      [{ name: 'x a', value: 'b' }],
      [{ name: 'x-a', value: ' ' }],
      [{ name: 'x-a', value: 'é' }],
      [row, { name: 'X-A', value: 'c' }],
      Array.from({ length: 11 }, (_, i) => ({ name: `x-${i}`, value: 'b' })),
    ]) {
      expect(validDraft({ ...draft, headers: bad }), JSON.stringify(bad)).toBe(false)
    }
  })

  it('checks the limits', () => {
    const empty = connectionDraft({})
    expect(validDraft(empty)).toBe(true)
    for (const bad of [
      { perMinute: '6001' },
      { perMinute: '1.5' },
      { answerSeconds: '9' },
      { answerSeconds: '601' },
      { signIn: 'api key' },
      { perMinute: '10', tenantPerMinute: '11' },
    ]) {
      expect(validDraft({ ...empty, ...bad }), JSON.stringify(bad)).toBe(false)
    }
  })
})
