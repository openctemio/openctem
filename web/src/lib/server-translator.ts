import { headers } from 'next/headers'

import { loadDictionary, translate, type Dictionary, type TranslateVars } from '@/lib/i18n'

export type ServerT = (key: string, fallback: string, vars?: TranslateVars) => string

/**
 * The translator of a server-rendered page or its metadata: the request's
 * locale (`x-locale`, set by the proxy), English outside a request.
 */
export async function serverTranslator(): Promise<ServerT> {
  let dict: Dictionary = {}
  try {
    dict = await loadDictionary((await headers()).get('x-locale') ?? undefined)
  } catch {
    // No request (a unit test, a static render): the English fallbacks.
  }
  return (key, fallback, vars) => translate(dict, key, fallback, vars)
}
