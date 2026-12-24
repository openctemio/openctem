/**
 * Providers that work through one of the compatible formats, by name. A choice
 * fills in the format, the address and the sign-in; what is saved is only those.
 */
export interface AIPreset {
  id: string
  /** A product name: the same in every language. */
  name: string
  provider: 'openai_compatible' | 'anthropic_compatible' | 'gemini_compatible'
  /** The base URL; {part} is what differs from account to account. */
  address: string
  part?: 'azureResource' | 'awsRegion'
  /** Where the key goes when it is not the usual place of the format. */
  signIn?: string
  note?: 'azureModel' | 'keyOnly'
}

export const AI_PRESETS: readonly AIPreset[] = [
  {
    id: 'azure',
    name: 'Azure OpenAI',
    provider: 'openai_compatible',
    address: 'https://{part}.openai.azure.com/openai/v1',
    part: 'azureResource',
    signIn: 'api-key',
    note: 'azureModel',
  },
  {
    id: 'bedrock',
    name: 'Amazon Bedrock',
    provider: 'openai_compatible',
    address: 'https://bedrock-runtime.{part}.amazonaws.com/openai/v1',
    part: 'awsRegion',
    note: 'keyOnly',
  },
  {
    id: 'bedrock-claude',
    name: 'Claude on Amazon Bedrock',
    provider: 'anthropic_compatible',
    address: 'https://bedrock-mantle.{part}.api.aws/anthropic',
    part: 'awsRegion',
    note: 'keyOnly',
  },
  {
    id: 'vertex',
    name: 'Vertex AI',
    provider: 'gemini_compatible',
    address: 'https://aiplatform.googleapis.com/v1/publishers/google',
    note: 'keyOnly',
  },
  {
    id: 'mistral',
    name: 'Mistral',
    provider: 'openai_compatible',
    address: 'https://api.mistral.ai/v1',
  },
  {
    id: 'cohere',
    name: 'Cohere',
    provider: 'openai_compatible',
    address: 'https://api.cohere.ai/compatibility/v1',
  },
  {
    id: 'deepseek',
    name: 'DeepSeek',
    provider: 'openai_compatible',
    address: 'https://api.deepseek.com',
  },
  {
    id: 'groq',
    name: 'Groq',
    provider: 'openai_compatible',
    address: 'https://api.groq.com/openai/v1',
  },
  {
    id: 'openrouter',
    name: 'OpenRouter',
    provider: 'openai_compatible',
    address: 'https://openrouter.ai/api/v1',
  },
]

export const presetOf = (id: string) => AI_PRESETS.find((p) => p.id === id)

/** One label of a host name, so that it can never change the host. */
export const validPresetPart = (part: string) =>
  /^[a-z0-9][a-z0-9-]{0,62}$/.test(part.trim().toLowerCase())

/** The base URL of a choice, or '' while its part is missing or wrong. */
export function presetAddress(preset: AIPreset, part: string): string {
  if (!preset.part) return preset.address
  return validPresetPart(part) ? preset.address.replace('{part}', part.trim().toLowerCase()) : ''
}

/** A choice somebody made, with the part they typed. */
export interface PresetChoice {
  id: string
  part: string
}

/** The choice a saved format and address stand for. */
export function findPreset(provider: string, baseUrl: string): PresetChoice | undefined {
  const url = baseUrl.trim().replace(/\/+$/, '')
  for (const p of AI_PRESETS) {
    if (p.provider !== provider) continue
    const [before, after] = p.address.split('{part}')
    const part =
      p.part && url.startsWith(before) && url.endsWith(after)
        ? url.slice(before.length, url.length - after.length)
        : ''
    if (presetAddress(p, part) === url && url !== '') return { id: p.id, part }
  }
  return undefined
}
