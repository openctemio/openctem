import type { AIProviderKind } from '../api/use-ai-settings'

/** The name of a provider: catalog key and English text. */
export const PROVIDER_LABEL: Record<AIProviderKind, [key: string, fallback: string]> = {
  claude: ['settings.ai.source.providerName.claude', 'Anthropic Claude'],
  openai: ['settings.ai.source.providerName.openai', 'OpenAI'],
  gemini: ['settings.ai.source.providerName.gemini', 'Google Gemini'],
  openai_compatible: [
    'settings.ai.source.providerName.openai_compatible',
    'OpenAI-compatible server',
  ],
  anthropic_compatible: [
    'settings.ai.source.providerName.anthropic_compatible',
    'Anthropic-compatible server',
  ],
  openai_responses: ['settings.ai.source.providerName.openai_responses', 'OpenAI Responses server'],
  gemini_compatible: [
    'settings.ai.source.providerName.gemini_compatible',
    'Gemini-compatible server',
  ],
}
