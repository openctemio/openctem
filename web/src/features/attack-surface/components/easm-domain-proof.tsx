'use client'

/**
 * Scoping › Domain proof (research/53 SC1, SC2): domains the organization has
 * proved it controls with a DNS TXT record. Proof never authorizes a scan by
 * itself; scope entries do. Proof is what platform sensors and intrusive
 * checks require (RFC-054 §8.1), and it marks every entry at or under the
 * domain as verified. Seeds are gone: a root domain to discover from is a
 * scope entry "*.example.com" with discovery on.
 *
 * The server is the boundary: it takes the tenant from the session, refuses
 * public suffixes, rate-limits checks and audits every change. Domains a
 * platform administrator set up for SSO are shown read-only.
 */

import { useMemo, useState } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import { GlobeLock, Plus, Trash2 } from 'lucide-react'
import { toast } from 'sonner'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { DataTable, EmptyState, ErrorState, NoResultsState } from '@/features/shared'
import { ToolbarAction } from '@/features/shared/components/toolbar-action'
import type { EASMVerifiedDomain } from '@/lib/api/generated'
import { getErrorMessage } from '@/lib/api/error-handler'
import { usePermissions, Permission } from '@/lib/permissions'
import { removeVerifiedDomain, useEASMVerifiedDomains } from '../hooks/use-easm-verified-domains'
import { VerifyDomainDialog } from './easm-verify-domain-dialog'
import { proofDomainOf } from '../lib/proof-domain'
import { useTranslation } from '@/context/i18n-provider'

export function EASMDomainProofPanel() {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const canWrite = can(Permission.ScopeWrite)
  const canDelete = can(Permission.ScopeDelete)
  const { domains, error, isLoading, mutate } = useEASMVerifiedDomains()
  // The list's own search (a few rows, filtered in the browser).
  const [query, setQuery] = useState('')
  const shown = useMemo(() => {
    const q = query.trim().toLowerCase()
    return q ? domains.filter((d) => (d.domain ?? '').toLowerCase().includes(q)) : domains
  }, [domains, query])
  // The Prove-a-domain surface: null closed, '' at its Domain field, a
  // domain prefilled (or that domain's record when the list holds it).
  const [verifying, setVerifying] = useState<string | null>(null)
  const [removing, setRemoving] = useState<EASMVerifiedDomain | null>(null)

  const columns = useMemo<ColumnDef<EASMVerifiedDomain>[]>(
    () => [
      {
        accessorKey: 'domain',
        meta: { kind: 'name', label: t('attackSurface.domainProof.col.domain', 'Domain') },
        header: t('attackSurface.domainProof.col.domain', 'Domain'),
      },
      {
        accessorKey: 'status',
        meta: { label: t('attackSurface.domainProof.col.proof', 'Proof') },
        header: t('attackSurface.domainProof.col.proof', 'Proof'),
        cell: ({ row }) => {
          const d = row.original
          const label =
            d.status === 'verified'
              ? t('attackSurface.domainProof.status.verified', 'Verified')
              : d.status === 'failed'
                ? t('attackSurface.domainProof.status.failed', 'Verification lost')
                : t('attackSurface.domainProof.status.pending', 'Waiting for the TXT record')
          return (
            <span className="flex items-center gap-2">
              <Badge variant={d.status === 'verified' ? 'default' : 'secondary'}>{label}</Badge>
              {d.managed && (
                <span className="text-xs text-muted-foreground">
                  {t('attackSurface.domainProof.managed', 'SSO, read-only')}
                </span>
              )}
            </span>
          )
        },
      },
      {
        id: 'actions',
        // Labelled buttons: as wide as they need (the 48 px actions column cut them).
        meta: { kind: 'decisions' },
        header: '',
        cell: ({ row }) => {
          const d = row.original
          if (d.managed) return null
          return (
            <span className="flex justify-end gap-2">
              {canWrite && d.status !== 'verified' && (
                <Button size="sm" variant="outline" onClick={() => setVerifying(d.domain ?? null)}>
                  {t('attackSurface.domainProof.check', 'Check')}
                </Button>
              )}
              {canDelete && (
                <Button
                  size="icon-sm"
                  variant="ghost"
                  aria-label={t('attackSurface.domainProof.remove', 'Remove {domain}', {
                    domain: d.domain ?? '',
                  })}
                  onClick={() => setRemoving(d)}
                >
                  <Trash2 className="h-4 w-4" aria-hidden />
                </Button>
              )}
            </span>
          )
        },
      },
    ],
    [t, canWrite, canDelete]
  )

  if (error) {
    return (
      <ErrorState
        title={t('attackSurface.domainProof.loadTitle', 'domain proof')}
        error={error}
        onRetry={() => void mutate()}
      />
    )
  }

  const remove = async () => {
    if (!removing?.id) return
    try {
      await removeVerifiedDomain(removing.id)
      toast.success(
        t('attackSurface.domainProof.removed', '{domain} removed', {
          domain: removing.domain ?? '',
        })
      )
      setRemoving(null)
      void mutate()
    } catch (e) {
      toast.error(
        getErrorMessage(
          e,
          t('attackSurface.domainProof.removeFailed', 'Could not remove the domain')
        )
      )
    }
  }

  // Searched text that is a domain the list does not hold: offer to prove it.
  const searched = proofDomainOf(query)
  const noMatch =
    canWrite && searched ? (
      <NoResultsState
        card={false}
        title={t('attackSurface.domainProof.noMatch', 'No proved domain matches')}
        hint={t('attackSurface.domainProof.noMatchHint', 'Prove {domain} to add it to this list.', {
          domain: searched,
        })}
        action={
          <Button size="sm" variant="outline" onClick={() => setVerifying(searched)}>
            <Plus aria-hidden />
            {t('attackSurface.domainProof.proveThis', 'Prove {domain}', { domain: searched })}
          </Button>
        }
      />
    ) : undefined

  return (
    <div className="space-y-4">
      {/* One toolbar (owner 2026-11-30): the list's one search at the start,
          "Prove a domain" and Display at the end. The domain is typed in the
          Prove-a-domain surface, under its label, never in a second box above
          the search. */}
      <DataTable
        columns={columns}
        data={shown}
        getRowId={(r) => r.id ?? r.domain ?? ''}
        caption={t('attackSurface.domainProof.caption', 'Proved domains')}
        showSearch={false}
        search={{
          value: query,
          onChange: setQuery,
          placeholder: t('attackSurface.domainProof.search', 'Search domains…'),
          label: t('attackSurface.domainProof.searchLabel', 'Search proved domains'),
        }}
        onClearFilters={() => setQuery('')}
        toolbarEnd={
          canWrite ? (
            <ToolbarAction
              primary
              icon={Plus}
              label={t('attackSurface.domainProof.prove', 'Prove a domain')}
              onClick={() => setVerifying('')}
            />
          ) : undefined
        }
        isLoading={isLoading}
        emptyState={{
          nothingYet: (
            <EmptyState
              card={false}
              icon={GlobeLock}
              title={t('attackSurface.domainProof.empty', 'No domain proved yet')}
              description={t(
                'attackSurface.domainProof.emptyHint',
                'Prove a domain you own with a DNS TXT record to confirm names under it as yours.'
              )}
            />
          ),
          noMatch,
        }}
      />
      <VerifyDomainDialog
        domain={verifying}
        existing={domains.find((d) => d.domain === verifying)}
        onOpenChange={(open) => !open && setVerifying(null)}
        onChanged={() => void mutate()}
      />
      <ConfirmDialog
        open={!!removing}
        onOpenChange={(open) => !open && setRemoving(null)}
        title={t('confirm.domainProof.removeTitle', 'Remove the domain {domain}?', {
          domain: removing?.domain ?? '',
        })}
        desc={t(
          'confirm.domainProof.removeDesc',
          'Entries under it stop showing as verified. Shared sensors and intrusive checks then refuse names under it.'
        )}
        confirmText={t('confirm.remove', 'Remove')}
        destructive
        handleConfirm={() => void remove()}
      />
    </div>
  )
}
