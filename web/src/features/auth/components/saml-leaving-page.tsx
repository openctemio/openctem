'use client'

import { useCallback, useEffect, useRef, useState } from 'react'

import { EntryCard } from '@/components/entry'
import { Skeleton } from '@/components/ui/skeleton'
import type { SSOLeavingPage } from '@/features/sso/types/sso.types'
import { post } from '@/lib/api/client'
import { isHttpsUrl } from '@/lib/redirect'
import { INVITATION_PAGE } from '../lib/invitation-token'
import { loginErrorHref } from '../lib/login-error'
import { LeavingNotice } from './leaving-notice'

export interface SamlLeavingPageProps {
  connection: string
  reauth?: boolean
  invitation?: boolean
  /** The short name the person typed, for the API to check. Never shown from here. */
  org?: string
}

/**
 * The API sends a SAML sign-in here when the organization entered the address
 * itself. The address of this page says only which connection: the API gives
 * the host and any name, and only the request Continue makes goes on.
 */
export function SamlLeavingPage({ connection, reauth, invitation, org }: SamlLeavingPageProps) {
  const [page, setPage] = useState<SSOLeavingPage | null>(null)
  const [busy, setBusy] = useState(false)
  const asked = useRef(false)

  const start = useCallback(
    async (confirmed: boolean) => {
      const query = [
        reauth && 'reauth=1',
        invitation && 'return=invitation',
        org && `org=${encodeURIComponent(org)}`,
      ]
        .filter(Boolean)
        .join('&')
      try {
        const res = await post<{ leave?: SSOLeavingPage; url?: string }>(
          `/api/v1/auth/saml/${encodeURIComponent(connection)}/login${query && `?${query}`}`,
          { confirmed }
        )
        if (res.leave) {
          setPage(res.leave)
          setBusy(false)
          return
        }
        if (!isHttpsUrl(res.url)) throw new Error('start_failed')
        window.location.replace(res.url)
      } catch {
        window.location.replace(loginErrorHref('saml_failed'))
      }
    },
    [connection, reauth, invitation, org]
  )

  useEffect(() => {
    // Once: a second start would replace the first one's cookies.
    if (asked.current) return
    asked.current = true
    void start(false)
  }, [start])

  return (
    <EntryCard aria-busy={!page || undefined}>
      {page ? (
        <LeavingNotice
          page={page}
          busy={busy}
          onContinue={() => {
            setBusy(true)
            void start(true)
          }}
          invitation={invitation}
          onBack={() => window.location.assign(invitation ? INVITATION_PAGE : '/login')}
        />
      ) : (
        <Skeleton className="h-40 w-full" />
      )}
    </EntryCard>
  )
}
