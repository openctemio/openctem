import { translate, type TranslateVars } from '@/lib/i18n'

/** The translator the pure helpers of the feed take (`useTranslation().t`). */
export type Translate = (key: string, fallback: string, vars?: TranslateVars) => string

/** English, for a caller with no translator at hand: the key's text, else the fallback. */
export const englishText: Translate = (key, fallback, vars) => translate({}, key, fallback, vars)
