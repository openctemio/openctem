'use client'

/**
 * The one place campaign kinds, types and stages get their words (en and vi
 * in the "campaigns" catalog). Never show a raw key: a type this build does
 * not know reads humanized.
 */

import { useCallback } from 'react'
import { useTranslation } from '@/context/i18n-provider'
import { humanizeIdentifier } from '@/lib/humanize-identifier'
import { statusEntry } from '@/lib/status-tones'
import type { CampaignKind, CampaignStage } from '../api/campaigns-api'

const KIND_FALLBACK: Record<CampaignKind, string> = { test: 'Test', fix: 'Fix' }

const TYPE_FALLBACK: Record<string, string> = {
  pentest: 'Pentest',
  red_team: 'Red team',
  bug_bounty: 'Bug bounty window',
  vuln_assessment: 'Vulnerability assessment',
  cloud_review: 'Cloud review',
  third_party: 'Third-party review',
  due_diligence: 'Due diligence',
  automated: 'Automated testing',
  fix: 'Fix campaign',
  emergency: 'Emergency response',
}

/** Status registry domain of each kind's stage chip. */
export const STAGE_DOMAIN = {
  test: 'testCampaignStage',
  fix: 'fixCampaignStage',
} as const satisfies Record<CampaignKind, string>

export function useKindLabel() {
  const { t } = useTranslation()
  return useCallback(
    (kind: CampaignKind) => t(`campaigns.kind.${kind}`, KIND_FALLBACK[kind] ?? kind),
    [t]
  )
}

export function useTypeLabel() {
  const { t } = useTranslation()
  return useCallback(
    (type: string) =>
      TYPE_FALLBACK[type]
        ? t(`campaigns.type.${type}`, TYPE_FALLBACK[type])
        : humanizeIdentifier(type),
    [t]
  )
}

/** One line on what a type is, under its choice in the new campaign dialog. */
export function useTypeHint() {
  const { t } = useTranslation()
  return useCallback((type: string) => t(`campaigns.typeHint.${type}`, ''), [t])
}

export function useStageLabel() {
  const { t } = useTranslation()
  return useCallback(
    (kind: CampaignKind, stage: CampaignStage) => {
      const entry = statusEntry(STAGE_DOMAIN[kind], stage)
      return entry ? t(entry.labelKey) : humanizeIdentifier(stage)
    },
    [t]
  )
}
