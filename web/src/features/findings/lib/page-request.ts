import type { FindingApiFilters } from '../api/finding-api.types'
import { NON_FILTER_PARAMS } from '../filters/model'
import { FINDINGS_LIST_HIDDEN_STATUSES } from './list-defaults'
import { PRACTICE_PARAM, parsePracticeView, practiceViewParams } from './practice'
import { INFORMATIONAL_ONLY, INFORMATIONAL_PARAM, informationalHidden } from './quick-views'
import { parseFindingLens } from './state-lens'

/**
 * What the Findings page asks the API for an address without a saved view, its
 * defaults included, so a count read elsewhere is the one the page shows.
 */
export function findingsPageRequest(
  search: URLSearchParams,
  includeInformational: boolean
): FindingApiFilters {
  const extra: Record<string, string> = {}
  for (const [name, value] of search)
    if (
      value &&
      !NON_FILTER_PARAMS.has(name) &&
      ![PRACTICE_PARAM, INFORMATIONAL_PARAM].includes(name)
    )
      extra[name] = value
  return {
    state: parseFindingLens(search.get('state')),
    ...(search.get('status') ? {} : { exclude_statuses: [...FINDINGS_LIST_HIDDEN_STATUSES] }),
    ...(search.get('q')?.trim() ? { search: search.get('q')!.trim() } : {}),
    ...practiceViewParams(parsePracticeView(search.get(PRACTICE_PARAM))),
    ...(search.get(INFORMATIONAL_PARAM) === INFORMATIONAL_ONLY ? { informational: true } : {}),
    ...(informationalHidden(search, includeInformational) ? { informational: false } : {}),
    extra,
  }
}
