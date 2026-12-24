import { describe, expect, it } from 'vitest'

import { requestAddress } from '../ai-connection'
import { AI_PRESETS, findPreset, presetAddress, presetOf } from '../ai-presets'

const address = (id: string, part = '') => presetAddress(presetOf(id)!, part)

describe('ready-made AI providers', () => {
  it('calls the documented address of each provider', () => {
    const calls = (id: string, part = '') =>
      requestAddress(presetOf(id)!.provider, address(id, part), 'm')
    expect(calls('mistral')).toBe('https://api.mistral.ai/v1/chat/completions')
    expect(calls('cohere')).toBe('https://api.cohere.ai/compatibility/v1/chat/completions')
    expect(calls('deepseek')).toBe('https://api.deepseek.com/chat/completions')
    expect(calls('groq')).toBe('https://api.groq.com/openai/v1/chat/completions')
    expect(calls('openrouter')).toBe('https://openrouter.ai/api/v1/chat/completions')
    expect(calls('azure', 'team-1')).toBe(
      'https://team-1.openai.azure.com/openai/v1/chat/completions'
    )
    expect(calls('bedrock', 'eu-west-1')).toBe(
      'https://bedrock-runtime.eu-west-1.amazonaws.com/openai/v1/chat/completions'
    )
    expect(calls('bedrock-claude', 'eu-west-1')).toBe(
      'https://bedrock-mantle.eu-west-1.api.aws/anthropic/v1/messages'
    )
    expect(calls('vertex')).toBe(
      'https://aiplatform.googleapis.com/v1/publishers/google/models/m:generateContent'
    )
    expect(AI_PRESETS).toHaveLength(9)
  })

  it('takes no part that could change the host', () => {
    for (const bad of ['', ' ', 'a.example.com/', 'a/b', 'a@b', 'a.b', 'a#', 'a?', '-a', 'a:1']) {
      expect(address('azure', bad), bad).toBe('')
      expect(address('bedrock', bad), bad).toBe('')
    }
    expect(address('bedrock', ' EU-West-1 ')).toContain('.eu-west-1.')
  })

  it('knows a saved address again, and only that one', () => {
    for (const p of AI_PRESETS) {
      const part = p.part ? 'team-1' : ''
      const saved = presetAddress(p, part)
      expect(findPreset(p.provider, saved)).toEqual({ id: p.id, part })
      expect(findPreset(p.provider, `${saved}/`)).toEqual({ id: p.id, part })
      expect(findPreset(p.provider, `${saved}/x`)).toBeUndefined()
    }
    expect(findPreset('openai_responses', 'https://api.groq.com/openai/v1')).toBeUndefined()
    expect(
      findPreset('openai_compatible', 'https://a.example.com/x.openai.azure.com/openai/v1')
    ).toBeUndefined()
    expect(findPreset('openai_compatible', '')).toBeUndefined()
  })
})
