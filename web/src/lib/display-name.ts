/**
 * The name a list shows for a row whose name is empty. One word everywhere
 * ("Untitled"), so a blank link or a blank heading never appears; a real name
 * is returned as it is.
 */
type Translate = (key: string, fallback?: string) => string

export function nameOrUntitled(name: string | null | undefined, t: Translate): string {
  if (typeof name === 'string' && name.trim() !== '') return name
  return t('common.untitled', 'Untitled')
}
