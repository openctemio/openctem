'use client'

/**
 * The organization's tightening switches (research note 549, W14): every rule
 * that blocks work by policy is off by default; this section lists each one
 * with the value in force, whether it is tightened, who last changed its
 * setting and the page to change it. The server reads them; nothing here
 * decides.
 */

import { SettingsRow, SettingsSection } from '@/features/shared'
import { TextLink } from '@/components/ui/text-link'
import { useTranslation } from '@/context/i18n-provider'
import { formatRelative } from '@/lib/format-date'
import { safeInternalHref } from '@/lib/safe-href'

/** One switch as GET /organization/security-overview lists it. */
export interface TighteningSwitch {
  id: string
  group: string
  state: string
  tightened: boolean
  /** "platform": the platform administrator sets it; not changed here. */
  source?: string
  changed_by?: string
  changed_at?: string
  link: string
}

/** Switches we advise on while they are at their default; the organization decides. */
const ADVISED = new Set(['findings.proof_to_close'])

export function TighteningSwitches({ switches }: { switches: TighteningSwitch[] }) {
  const { t, locale } = useTranslation()
  if (switches.length === 0) return null
  const tightened = switches.filter((s) => s.tightened).length
  return (
    <SettingsSection
      framed
      id="security-tightening"
      title={t('securityOverview.switches.title')}
      description={t('securityOverview.switches.description', undefined, { count: tightened })}
    >
      {switches.map((s) => {
        const href = safeInternalHref(s.link)
        const title = t(`securityOverview.switch.${s.id}`, s.id)
        const platform = s.source === 'platform'
        // A value may need its own words for one switch ("all" findings, "all"
        // rights); else the shared word.
        const state = t(
          `securityOverview.switchState.${s.id}.${s.state}`,
          t(`securityOverview.switchState.${s.state}`, s.state)
        )
        const changed = platform
          ? t('securityOverview.switches.platformHint')
          : s.changed_by && s.changed_at
            ? t('securityOverview.switches.changed', undefined, {
                who: s.changed_by,
                when: formatRelative(s.changed_at, locale),
              })
            : t('securityOverview.switches.never')
        return (
          <SettingsRow
            key={s.id}
            id={`switch-${s.id}`}
            label={
              <span className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
                <span className="min-w-0">{title}</span>
                <span
                  className="text-dense text-muted-foreground"
                  data-testid={`switch-state-${s.id}`}
                >
                  {platform
                    ? t('securityOverview.switches.platform', undefined, { state })
                    : s.tightened
                      ? t('securityOverview.switches.tightened', undefined, { state })
                      : t('securityOverview.switches.default', undefined, { state })}
                </span>
                {href && (
                  <TextLink
                    href={href}
                    className="text-dense font-medium text-signal-text"
                    aria-label={t(
                      platform
                        ? 'securityOverview.switches.viewNamed'
                        : 'securityOverview.switches.changeNamed',
                      undefined,
                      {
                        name: title,
                      }
                    )}
                  >
                    {t(
                      platform
                        ? 'securityOverview.switches.view'
                        : 'securityOverview.switches.change'
                    )}
                  </TextLink>
                )}
              </span>
            }
            hint={
              ADVISED.has(s.id) && !s.tightened
                ? `${changed} ${t(`securityOverview.switchAdvice.${s.id}`)}`
                : changed
            }
          />
        )
      })}
    </SettingsSection>
  )
}
