'use client'

/** "Check a branch": says whether a typed branch or tag passes the branch and tag list being edited. */

import { useState } from 'react'
import { Input } from '@/components/ui/input'
import { useTranslation } from '@/context/i18n-provider'
import { checkTypedRef } from '../lib/ref-rules'
import { Field } from './ci-form-parts'

export function CIRefCheck({ entries }: { entries: string[] }) {
  const { t } = useTranslation()
  const [typed, setTyped] = useState('')
  const result = typed.trim() ? checkTypedRef(entries, typed) : null
  let message = ''
  if (result) {
    if (!result.admitted) message = t('scans.ci.trust.refsCheckNo', 'Not allowed')
    else if (result.entry)
      message = t('scans.ci.trust.refsCheckBy', 'Allowed by {entry}', { entry: result.entry })
    else message = t('scans.ci.trust.refsCheckAny', 'Allowed, the list is empty')
  }
  return (
    <Field
      label={t('scans.ci.trust.refsCheck', 'Check a branch')}
      id="ci-ref-check"
      hint={t(
        'scans.ci.trust.refsCheckHint',
        'Type a branch, a tag (refs/tags/v1.0), a pull request (pull/12) or a merge request (merge-requests/3).'
      )}
    >
      <Input
        id="ci-ref-check"
        placeholder={t('scans.ci.trust.refsCheckPlaceholder', 'feature/SDLCLAB-7-template-mr')}
        value={typed}
        onChange={(e) => setTyped(e.target.value)}
      />
      {result && (
        <p
          className={result.admitted ? 'text-cap text-success' : 'text-cap text-muted-foreground'}
          role="status"
          data-testid="ci-ref-check-result"
        >
          {message}
        </p>
      )}
    </Field>
  )
}
