/**
 * One registry of workflow status values and how they read: per domain, each
 * value maps to a tone (the categories of lib/status-colors.ts, the one colour
 * source), a progression icon and the i18n key of its label. StatusChip
 * (features/shared/components/status-chip.tsx) reads it and renders a
 * StatusLozenge, so a status reads the same on every page (a draft campaign is
 * "Draft", never "Open"). This file holds no colour.
 */

import type { StatusTone } from '@/lib/status-colors'
import {
  CheckCircleGlyph,
  DashedCircleGlyph,
  HalfCircleGlyph,
  RingDotGlyph,
  SlashedCircleGlyph,
  ThreeQuarterCircleGlyph,
  type StatusGlyph,
} from '@/components/ui/status-glyphs'
import { Clock } from 'lucide-react'

export type { StatusTone }

export interface StatusEntry {
  tone: StatusTone
  icon: StatusGlyph
  labelKey: string
}

export const STATUS_TONES = {
  remediationCampaign: {
    draft: {
      tone: 'triage',
      icon: DashedCircleGlyph,
      labelKey: 'remediationCampaigns.status.draft',
    },
    active: {
      tone: 'progress',
      icon: HalfCircleGlyph,
      labelKey: 'remediationCampaigns.status.active',
    },
    completed: {
      tone: 'resolved',
      icon: CheckCircleGlyph,
      labelKey: 'remediationCampaigns.status.completed',
    },
    canceled: {
      tone: 'closed',
      icon: SlashedCircleGlyph,
      labelKey: 'remediationCampaigns.status.canceled',
    },
  },
  // Campaign stages (server/docs/architecture/campaigns.md), one domain per
  // kind: the work step reads "Testing" on a Test campaign, "Fixing" on a Fix one.
  testCampaignStage: {
    plan: { tone: 'triage', icon: DashedCircleGlyph, labelKey: 'campaigns.stage.plan' },
    work: { tone: 'progress', icon: HalfCircleGlyph, labelKey: 'campaigns.stage.test.work' },
    report: {
      tone: 'progress',
      icon: ThreeQuarterCircleGlyph,
      labelKey: 'campaigns.stage.report',
    },
    verify: {
      tone: 'progress',
      icon: ThreeQuarterCircleGlyph,
      labelKey: 'campaigns.stage.verify',
    },
    follow_up: { tone: 'waiting', icon: Clock, labelKey: 'campaigns.stage.follow_up' },
    closed: { tone: 'resolved', icon: CheckCircleGlyph, labelKey: 'campaigns.stage.closed' },
    on_hold: { tone: 'waiting', icon: Clock, labelKey: 'campaigns.stage.on_hold' },
    canceled: { tone: 'closed', icon: SlashedCircleGlyph, labelKey: 'campaigns.stage.canceled' },
  },
  fixCampaignStage: {
    plan: { tone: 'triage', icon: DashedCircleGlyph, labelKey: 'campaigns.stage.plan' },
    work: { tone: 'progress', icon: HalfCircleGlyph, labelKey: 'campaigns.stage.fix.work' },
    report: {
      tone: 'progress',
      icon: ThreeQuarterCircleGlyph,
      labelKey: 'campaigns.stage.report',
    },
    verify: {
      tone: 'progress',
      icon: ThreeQuarterCircleGlyph,
      labelKey: 'campaigns.stage.verify',
    },
    follow_up: { tone: 'waiting', icon: Clock, labelKey: 'campaigns.stage.follow_up' },
    closed: { tone: 'resolved', icon: CheckCircleGlyph, labelKey: 'campaigns.stage.closed' },
    on_hold: { tone: 'waiting', icon: Clock, labelKey: 'campaigns.stage.on_hold' },
    canceled: { tone: 'closed', icon: SlashedCircleGlyph, labelKey: 'campaigns.stage.canceled' },
  },
  remediationTask: {
    open: { tone: 'open', icon: RingDotGlyph, labelKey: 'remediationHub.state.open' },
    in_progress: {
      tone: 'progress',
      icon: HalfCircleGlyph,
      labelKey: 'remediationHub.state.in_progress',
    },
    verifying: {
      tone: 'progress',
      icon: ThreeQuarterCircleGlyph,
      labelKey: 'remediationHub.state.verifying',
    },
    on_hold: { tone: 'waiting', icon: Clock, labelKey: 'remediationHub.state.on_hold' },
    done: { tone: 'resolved', icon: CheckCircleGlyph, labelKey: 'remediationHub.state.done' },
    closed_unverified: {
      tone: 'closed',
      icon: SlashedCircleGlyph,
      labelKey: 'remediationHub.state.closed_unverified',
    },
    canceled: {
      tone: 'closed',
      icon: SlashedCircleGlyph,
      labelKey: 'remediationHub.state.canceled',
    },
    archived: {
      tone: 'closed',
      icon: SlashedCircleGlyph,
      labelKey: 'remediationHub.state.archived',
    },
  },
  // Organization sensor enrollment tokens.
  enrollmentToken: {
    active: { tone: 'progress', icon: HalfCircleGlyph, labelKey: 'sensors.tokens.state.active' },
    exhausted: {
      tone: 'closed',
      icon: CheckCircleGlyph,
      labelKey: 'sensors.tokens.state.exhausted',
    },
    expired: { tone: 'closed', icon: Clock, labelKey: 'sensors.tokens.state.expired' },
    revoked: {
      tone: 'closed',
      icon: SlashedCircleGlyph,
      labelKey: 'sensors.tokens.state.revoked',
    },
  },
  // An upload or run receipt (findings/imports): where its processing stands.
  ingestReceipt: {
    queued: {
      tone: 'triage',
      icon: DashedCircleGlyph,
      labelKey: 'findings.receiptHistory.status.queued',
    },
    processing: {
      tone: 'progress',
      icon: HalfCircleGlyph,
      labelKey: 'findings.receiptHistory.status.processing',
    },
    completed: {
      tone: 'resolved',
      icon: CheckCircleGlyph,
      labelKey: 'findings.receiptHistory.status.completed',
    },
    failed: { tone: 'open', icon: RingDotGlyph, labelKey: 'findings.receiptHistory.status.failed' },
    // Not a server status: a completed receipt that could not store some of
    // its findings or reported problems (lib/import-rows.ts receiptIssue).
    partial: {
      tone: 'waiting',
      icon: ThreeQuarterCircleGlyph,
      labelKey: 'findings.receiptHistory.status.partial',
    },
  },
  // A sensor report held for review (api RFC-040 §5.3).
  heldResult: {
    pending: { tone: 'triage', icon: DashedCircleGlyph, labelKey: 'sensors.held.status.pending' },
    accepted: {
      tone: 'resolved',
      icon: CheckCircleGlyph,
      labelKey: 'sensors.held.status.accepted',
    },
    discarded: {
      tone: 'closed',
      icon: SlashedCircleGlyph,
      labelKey: 'sensors.held.status.discarded',
    },
  },
  // Web page monitoring watches (RFC-138): the outcome of the last check.
  webWatch: {
    pending: { tone: 'triage', icon: DashedCircleGlyph, labelKey: 'pageMonitor.state.pending' },
    ok: { tone: 'resolved', icon: CheckCircleGlyph, labelKey: 'pageMonitor.state.ok' },
    failed: { tone: 'open', icon: RingDotGlyph, labelKey: 'pageMonitor.state.failed' },
    blocked: { tone: 'closed', icon: SlashedCircleGlyph, labelKey: 'pageMonitor.state.blocked' },
    waiting: { tone: 'waiting', icon: Clock, labelKey: 'pageMonitor.state.waiting' },
    off: { tone: 'closed', icon: SlashedCircleGlyph, labelKey: 'pageMonitor.state.off' },
  },
} as const satisfies Record<string, Record<string, StatusEntry>>

export type StatusDomain = keyof typeof STATUS_TONES

/** The entry of a status value, or undefined for a value the registry does not know. */
export function statusEntry(domain: StatusDomain, value: string): StatusEntry | undefined {
  const map: Record<string, StatusEntry> = STATUS_TONES[domain]
  return Object.prototype.hasOwnProperty.call(map, value) ? map[value] : undefined
}
