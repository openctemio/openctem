'use client'

import { useCallback } from 'react'

import { useTranslation } from '@/context/i18n-provider'
import { permissionName } from '@/lib/permissions/permission-name'

/**
 * Plain words for the access tokens a key or connection carries
 * ("findings:read"). A token with no wording of its own is named by the shared
 * permission names; anything that is not a token reads "Other access" with its
 * own name, so different unknown values stay apart.
 */
export function usePermissionLabel() {
  const { t } = useTranslation()

  return useCallback(
    (token: string): string => {
      switch (token) {
        case 'assets:read':
          return t('settings.perm.assetsRead', 'Read assets')
        case 'assets:write':
          return t('settings.perm.assetsWrite', 'Change assets')
        case 'findings:read':
          return t('settings.perm.findingsRead', 'Read findings')
        case 'findings:write':
          return t('settings.perm.findingsWrite', 'Change findings')
        case 'scans:read':
          return t('settings.perm.scansRead', 'Read scans')
        case 'scans:write':
          return t('settings.perm.scansWrite', 'Change scans')
        case 'integrations:read':
          return t('settings.perm.integrationsRead', 'Read integrations')
        case 'compliance:frameworks:read':
          return t('settings.perm.complianceRead', 'Read compliance frameworks')
        case 'pentest:campaigns:read':
          return t('settings.perm.pentestCampaignsRead', 'Read pentest campaigns')
        case 'pentest:findings:read':
          return t('settings.perm.pentestFindingsRead', 'Read pentest findings')
        case 'pentest:retests:read':
          return t('settings.perm.pentestRetestsRead', 'Read pentest retests')
        case 'pentest:templates:read':
          return t('settings.perm.pentestTemplatesRead', 'Read pentest templates')
        default:
          // Any other token reads as plain words from the shared permission
          // names ("View attack paths"), never one vague label for all of them.
          return /^[a-z][a-z0-9_]*(?::[a-z][a-z0-9_]*)+$/.test(token)
            ? permissionName(token, t)
            : // Unknown values are named once, by their own (short) name, so
              // three of them never read as three identical "Other access".
              t('settings.perm.otherNamed', 'Other access: {name}', {
                name: token.length > 64 ? `${token.slice(0, 63)}…` : token,
              })
      }
    },
    [t]
  )
}
