import { useTranslation } from '@/context/i18n-provider'

/**
 * An example value shown in an empty field must read as a hint, not as text
 * someone typed: "e.g. semgrep", never a bare "semgrep" above a red "Name is
 * required". Every literal example placeholder goes through this hook, so the
 * wording is one string per language (placeholder-hints.test.ts keeps new
 * fields on it).
 *
 *   const example = useExamplePlaceholder()
 *   <Input placeholder={example('semgrep')} />
 */
export function useExamplePlaceholder(): (example: string) => string {
  const { t } = useTranslation()
  return (example: string) => t('common.examplePlaceholder', 'e.g. {example}', { example })
}
