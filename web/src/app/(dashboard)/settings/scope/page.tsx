'use client'

/**
 * Settings › Scanning › Scope policy (RFC-054 §6.3): the organization's scope
 * knobs and the values in effect, and the domains it proved (DNS TXT; the
 * old Scope > Domain proof tab redirects here). Reading needs scope:read; saving needs
 * scope:approve and step-up (enforced by the API).
 */

import { Fence } from 'lucide-react'
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { SettingsPage, SettingsSection } from '@/features/shared'
import { EASMDomainProofPanel } from '@/features/attack-surface/components/easm-domain-proof'
import { useModuleEnabled } from '@/features/integrations/api/use-tenant-modules'
import { useScopeSettingsApi } from '@/features/scope'
import { ScopeSettingsForm } from '@/features/scope/components/scope-settings-form'
import { Permission, useHasPermission } from '@/lib/permissions'

export default function ScopeSettingsPage() {
  const { t } = useTranslation()
  const { data, error, isLoading, mutate } = useScopeSettingsApi()
  const canEdit = useHasPermission(Permission.ScopeApprove)
  // Proved domains: the attack surface module's list (DNS TXT proof).
  const proofEnabled = useModuleEnabled('attack_surface')

  return (
    <SettingsPage
      title={t('scope.settings.title', 'Scope policy')}
      description={t(
        'scope.settings.description',
        'Who may widen what your organization probes, how many must approve, and how one-off entries and discovered names behave.'
      )}
      actions={
        <Button asChild variant="outline">
          <Link href="/scope">
            <Fence aria-hidden />
            {t('scope.settings.entriesLink', 'Scope entries')}
          </Link>
        </Button>
      }
      state={error ? 'error' : isLoading || !data ? 'loading' : 'ready'}
      error={error}
      onRetry={() => void mutate()}
      readOnly={
        canEdit
          ? false
          : t(
              'scope.settings.viewOnly',
              'View only. Only scope approvers can change these settings.'
            )
      }
    >
      {data && <ScopeSettingsForm settings={data} />}
      {data && proofEnabled && (
        <SettingsSection
          framed
          id="proof"
          rows="table"
          title={t('scope.settings.provedDomains', 'Proved domains')}
          description={t(
            'scope.settings.provedDomainsHint',
            'Proved by a DNS record. Proof puts nothing in scope by itself.'
          )}
        >
          <EASMDomainProofPanel />
        </SettingsSection>
      )}
    </SettingsPage>
  )
}
