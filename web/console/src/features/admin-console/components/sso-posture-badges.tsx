import { useTranslation } from '@/context/i18n-provider'
import { EmptyCell } from '@/features/shared/components/empty-cell'
import { Badge } from '@/components/ui/badge'
import type { AdminOrganization } from '../types'

/** Compact SSO posture of an organization: what is configured and enforced. */
export function SSOPostureBadges({ org }: { org: AdminOrganization }) {
  const { t } = useTranslation()

  const parts = [
    org.saml_enabled && 'SAML',
    org.active_identity_providers > 0 &&
      t(
        'admin.ssoPostureBadges.oidcProviders',
        '{count, plural, one {# OIDC provider} other {# OIDC providers}}',
        { count: org.active_identity_providers }
      ),
  ].filter(Boolean) as string[]

  if (parts.length === 0) {
    return (
      <EmptyCell
        className="text-body"
        title={t(
          'admin.ssoPostureBadges.noneTitle',
          'No single sign-on is set up for this organization'
        )}
      />
    )
  }
  return (
    <span className="flex flex-wrap gap-1">
      {parts.map((p) => (
        <Badge key={p} variant="secondary" className="font-normal">
          {p}
        </Badge>
      ))}
      {org.sso_enforced && (
        <Badge className="font-normal">{t('admin.ssoPostureBadges.enforced', 'Enforced')}</Badge>
      )}
    </span>
  )
}
