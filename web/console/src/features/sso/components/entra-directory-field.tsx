'use client'

/**
 * The Entra ID directory of a provider: its GUID, or a domain that is looked
 * up when the field is left. The person sees the GUID before saving; the
 * domain is kept only to say later that it moved to another directory.
 */

import { useId, useState } from 'react'
import useSWR from 'swr'
import { Loader2 } from 'lucide-react'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { useTranslation } from '@/context/i18n-provider'
import { FieldError } from '@/features/shared/components/forms/field-error'
import { useExamplePlaceholder } from '@/features/shared/lib/example-placeholder'
import { getErrorMessage } from '@/lib/api/error-handler'
import { adminFetch } from '@console/lib/admin-api/client'
import { isEntraDirectoryId } from '../lib/entra-directory'

interface EntraDirectory {
  domain: string
  directory_id: string
}

function lookUp(tenantId: string, domain: string) {
  return adminFetch<EntraDirectory>(`/tenants/${tenantId}/sso/entra-directory`, {
    method: 'POST',
    body: { domain },
  })
}

export interface EntraDirectoryValue {
  /** The GUID, or the text being typed. */
  directory: string
  /** The domain the GUID was found by, '' when the GUID was entered. */
  domain: string
}

export function EntraDirectoryField({
  tenantId,
  value,
  saved,
  onChange,
}: {
  tenantId: string
  value: EntraDirectoryValue
  /** The stored pair, to say when the domain moved. */
  saved: EntraDirectoryValue | undefined
  onChange: (value: EntraDirectoryValue) => void
}) {
  const { t } = useTranslation()
  const example = useExamplePlaceholder()
  const id = useId()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  // Only a failed lookup is silent here: it says nothing about the domain.
  const { data: now } = useSWR(
    saved?.domain ? `/tenants/${tenantId}/sso/entra-directory?domain=${saved.domain}` : null,
    () => lookUp(tenantId, saved?.domain ?? ''),
    { revalidateOnFocus: false, shouldRetryOnError: false }
  )
  const moved = !!saved && !!now && now.directory_id !== saved.directory.toLowerCase()

  const leave = async () => {
    const text = value.directory.trim()
    if (!text || isEntraDirectoryId(text)) return
    setBusy(true)
    setError('')
    try {
      const found = await lookUp(tenantId, text)
      onChange({ directory: found.directory_id, domain: found.domain })
    } catch (e) {
      setError(
        getErrorMessage(e, t('admin.entraDirectory.failed', 'Could not look up this domain'))
      )
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="space-y-2">
      <Label htmlFor={id}>{t('admin.entraDirectory.label', 'Directory ID or domain')}</Label>
      <Input
        id={id}
        value={value.directory}
        onChange={(e) => {
          setError('')
          onChange({ directory: e.target.value, domain: '' })
        }}
        onBlur={() => void leave()}
        placeholder={example('example.com')}
        aria-invalid={!!error}
        aria-describedby={error ? `${id}-error` : `${id}-hint`}
        disabled={busy}
      />
      <div id={`${id}-hint`} aria-live="polite">
        {busy ? (
          <p className="text-body text-muted-foreground flex items-center gap-2">
            <Loader2 className="h-4 w-4 animate-spin" />
            {t('admin.entraDirectory.looking', 'Looking up the directory…')}
          </p>
        ) : value.domain ? (
          <p className="text-body text-muted-foreground">
            {t('admin.entraDirectory.found', 'This is the directory of {domain}.', {
              domain: value.domain,
            })}
          </p>
        ) : null}
      </div>
      {error && <FieldError id={`${id}-error`} error={error} />}
      {moved && (
        <p className="text-body" role="status" data-testid="entra-directory-moved">
          {t(
            'admin.entraDirectory.moved',
            '{domain} now belongs to directory {directory}. Sign-in still uses the saved one. To change it, enter the domain again.',
            { domain: now.domain, directory: now.directory_id }
          )}
        </p>
      )}
    </div>
  )
}
