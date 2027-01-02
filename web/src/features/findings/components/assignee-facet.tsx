'use client'

import { useState } from 'react'
import { useTranslation } from '@/context/i18n-provider'
import { FacetOption, FacetSection } from '@/features/shared/components/facet-filter-panel'
import { withFilter, type FieldContract } from '@/features/findings/filters/model'
import { AssigneeSelect } from './assignee-select'

/** The assignee filter as the API's contract describes it. */
const FIELD: FieldContract = { name: 'assigned_to', type: 'id', ops: ['in', 'not_in', 'is_null'] }

/**
 * The assignee in the filter panel and the phone's filter sheet: nobody, or
 * the people picked from the member list. It writes the same params as Add
 * filter, so its chips and saved views are the same.
 */
export function AssigneeFacet({
  search,
  onChange,
  people,
}: {
  search: URLSearchParams
  onChange: (next: URLSearchParams) => void
  /** Names already on the page, by user id. */
  people: ReadonlyMap<string, string>
}) {
  const { t } = useTranslation()
  const [picked, setPicked] = useState<ReadonlyMap<string, string>>(new Map())
  const ids = (search.get('assigned_to') ?? '').split(',').filter(Boolean)
  const nobody = search.get('assigned_to_null') === 'true'

  // Nobody and a person exclude each other: choosing one clears the other.
  const choose = (next: string[], none: boolean) =>
    onChange(
      withFilter(withFilter(search, FIELD, 'in', next), FIELD, 'is_null', none ? ['true'] : [])
    )

  return (
    <FacetSection
      title={t('findings.filter.field.assigned_to', 'Assignee')}
      selectedCount={ids.length + Number(nobody)}
    >
      <FacetOption
        label={t('findings.turn.noFixer', 'No assignee yet')}
        checked={nobody}
        onCheckedChange={(on) => choose([], on)}
      />
      {ids.map((id) => (
        <FacetOption
          key={id}
          label={people.get(id) || picked.get(id) || `${id.slice(0, 8)}…`}
          checked
          onCheckedChange={() =>
            choose(
              ids.filter((x) => x !== id),
              false
            )
          }
        />
      ))}
      <div className="px-1.5 py-1">
        <AssigneeSelect
          layout="field"
          placeholder={t('findings.filter.pickPerson', 'Pick a person…')}
          onChange={(user) => {
            if (!user) return
            setPicked((prev) => new Map(prev).set(user.id, user.name))
            choose([...new Set([...ids, user.id])], false)
          }}
        />
      </div>
    </FacetSection>
  )
}
