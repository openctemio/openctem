import type { useTranslation } from '@/context/i18n-provider'
import type { MappingProfile } from '../types/ticket-mapping.types'

type T = ReturnType<typeof useTranslation>['t']

/** A mapping's publication state in plain words, the same on the list and
 *  in the editor: never published, published, or published with changes not
 *  yet published. */
export function mappingStatusText(
  p: Pick<MappingProfile, 'published_version' | 'draft_version'>,
  t: T
): string {
  if (p.published_version === 0) {
    return t('ticketMapping.list.draftOnly', 'Draft, not published')
  }
  if (p.draft_version > 0) {
    return t('ticketMapping.list.publishedWithDraft', 'Published v{v}, changes not published', {
      v: p.published_version,
    })
  }
  return t('ticketMapping.list.published', 'Published v{v}', { v: p.published_version })
}
