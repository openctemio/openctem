import type { useTranslation } from '@/context/i18n-provider'
import type { AIDataCeiling } from '../api/use-ai-use-cases'

type T = ReturnType<typeof useTranslation>['t']

/** The kinds of value that can be masked, in English. */
export const MASKED_KINDS: Record<string, { title: string; desc: string }> = {
  hosts: { title: 'Host names and domains', desc: 'api.example.com becomes api.DOMAIN_x' },
  ips: {
    title: 'IP addresses and networks',
    desc: 'Keeps whether an address is public or private',
  },
  emails: { title: 'E-mail addresses', desc: 'Every e-mail address in the text' },
  users: { title: 'User names', desc: 'The people on the finding and its asset' },
  url_params: { title: 'URL ids and parameters', desc: 'Keeps the path shape and query keys' },
  orgs: { title: 'Organization names', desc: 'Your organization’s name and the terms below' },
  tickets: { title: 'Ticket ids', desc: 'PROJ-123 style ids; CVE and CWE ids stay readable' },
}

/** The name of a kind of masked value, the same in the settings and on an answer. */
export function maskedKindName(t: T, kind: string): string {
  if (kind === 'secrets') return t('settings.ai.masking.secrets', 'Secrets')
  return t(`settings.ai.masking.class.${kind}`, MASKED_KINDS[kind]?.title ?? kind)
}

/**
 * The masked kinds as one list, read like a sentence: only its first word starts
 * with a capital, a word like IP or URL stays as it is.
 */
export function maskedKindList(t: T, kinds: string[]): string[] {
  return kinds.map((kind, i) => {
    const name = maskedKindName(t, kind)
    return i === 0 || /^\p{Lu}{2}/u.test(name) ? name : name.charAt(0).toLowerCase() + name.slice(1)
  })
}

/** The highest class of data that may be sent, in English. */
export const DATA_CEILINGS: Record<AIDataCeiling, { label: string; hint: string }> = {
  public: { label: 'Public', hint: 'Public ids only: CVE, CWE, OWASP, KEV and EPSS.' },
  internal: {
    label: 'Internal',
    hint: 'Public ids and the finding’s title, description, severity, source, file and line, and asset facts.',
  },
  restricted: {
    label: 'Restricted',
    hint: 'Public ids, the finding’s details, asset facts and the code snippet.',
  },
}

export function ceilingName(t: T, ceiling: string): string {
  return t(
    `settings.ai.useCases.class.${ceiling}`,
    DATA_CEILINGS[ceiling as AIDataCeiling]?.label ?? ceiling
  )
}

export function ceilingHint(t: T, ceiling: string): string {
  return t(
    `settings.ai.useCases.classHint.${ceiling}`,
    DATA_CEILINGS[ceiling as AIDataCeiling]?.hint ?? ''
  )
}
