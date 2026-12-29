'use client'

import { useTranslation } from '@/context/i18n-provider'
import { useMyGroups } from '@/features/access-control/api/use-groups'
import { useMyRoles } from '@/features/access-control/api/use-roles'

/**
 * How far the person's reach goes, for an empty list:
 * - `full`: a role gives all the data of the organization;
 * - `team`: the data of their teams;
 * - `no_team`: they are in no team, so nothing is shared with them;
 * - undefined: not known yet (nothing is claimed).
 */
export type DataReach = 'full' | 'team' | 'no_team'

/**
 * A list that comes back empty must name the true reason. "No findings yet.
 * Run a scan" is wrong for someone whom the organization's findings are
 * simply not shared with, and offers actions they cannot take. Every empty
 * state of a scoped list asks this one hook, then `useScopedEmptyText`.
 */
export function useDataReach(enabled = true): DataReach | undefined {
  const groups = useMyGroups(enabled)
  const roles = useMyRoles(enabled)
  if (!enabled || groups.isLoading || roles.isLoading || groups.isError || roles.isError) {
    return undefined
  }
  if (roles.roles.some((r) => r.has_full_data_access)) return 'full'
  return groups.groups.length === 0 ? 'no_team' : 'team'
}

export type ScopedEmptyThing = 'findings' | 'imports' | 'components' | 'assets' | 'exposures'

/**
 * The empty-state words for a person whose reach is narrower than the
 * organization, or undefined when the normal empty state is the true one
 * (full reach, or not known). Offers no way to create: the normal state's
 * actions are for someone who can bring data in and see it.
 */
export function useScopedEmptyText(
  thing: ScopedEmptyThing,
  reach: DataReach | undefined
): { title: string; description: string } | undefined {
  const { t } = useTranslation()
  if (thing === 'assets' && (reach === 'no_team' || reach === 'team')) {
    // One text for both: a person can also be given an asset directly, so
    // "you have no team" is not the reason by itself.
    return {
      title: t('common.scopedEmpty.assetsTitle', 'You cannot see any assets yet'),
      description: t(
        'common.scopedEmpty.assets',
        'Your organization has not shared any assets with you. Ask an organization administrator to add you to a team that sees them.'
      ),
    }
  }
  if (thing === 'exposures' && (reach === 'no_team' || reach === 'team')) {
    return {
      title: t('common.scopedEmpty.exposuresTitle', 'No exposures on assets shared with you'),
      description: t(
        'common.scopedEmpty.exposures',
        'If you expected some, ask an organization administrator to add you to a team that sees those assets.'
      ),
    }
  }
  if (thing === 'assets' || thing === 'exposures') return undefined
  if (reach === 'no_team') {
    const description = {
      findings: t(
        'common.scopedEmpty.findings',
        'No findings are shared with you. Ask an organization administrator to add you to a team.'
      ),
      imports: t(
        'common.scopedEmpty.imports',
        'You see the imports of your teams, and you have no team. Ask an organization administrator to add you to a team.'
      ),
      components: t(
        'common.scopedEmpty.components',
        'No packages are shared with you. Ask an organization administrator to add you to a team.'
      ),
    }[thing]
    return { title: t('common.scopedEmpty.title', 'You are not in a team yet'), description }
  }
  if (reach === 'team') {
    return {
      findings: {
        title: t('common.scopedEmpty.teamFindingsTitle', 'No findings on what is shared with you'),
        description: t(
          'common.scopedEmpty.teamFindings',
          'Your teams have no findings yet. They appear when a scan or an import brings some in for your assets.'
        ),
      },
      imports: {
        title: t('common.scopedEmpty.teamImportsTitle', 'No imports you can see'),
        description: t(
          'common.scopedEmpty.teamImports',
          'You see the imports that touch your teams assets. There are none yet.'
        ),
      },
      components: {
        title: t(
          'common.scopedEmpty.teamComponentsTitle',
          'No packages on what is shared with you'
        ),
        description: t(
          'common.scopedEmpty.teamComponents',
          'The assets shared with you have no packages yet. They appear when a dependency scan or an SBOM import covers those assets.'
        ),
      },
    }[thing]
  }
  return undefined
}
