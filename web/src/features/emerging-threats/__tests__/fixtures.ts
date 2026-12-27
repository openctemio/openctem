import type {
  EmergingThreatAsset,
  EmergingThreatDetail,
  EmergingThreatHost,
  EmergingThreatHostService,
  EmergingThreatSummary,
} from '../types'

export const summary = (over: Partial<EmergingThreatSummary> = {}): EmergingThreatSummary => ({
  id: 'a1',
  vuln_id: 'CVE-2026-1000',
  title: 'Remote code execution in Widget',
  severity: 'critical',
  level: 'immediate',
  tier: 'confirmed',
  state: 'new',
  ets: 82,
  in_kev: true,
  kev_ransomware: true,
  epss: 0.5,
  confirmed_hosts: 3,
  likely_hosts: 1,
  possible_hosts: 2,
  internet_facing_hosts: 1,
  critical_hosts: 1,
  product: 'Widget',
  product_count: 2,
  ets_breakdown: {
    exploitation: 40,
    severity: 20,
    exposure: 15,
    freshness: 7,
    confidence: 1,
    total: 82,
  },
  last_event_kind: 'kev_added',
  event_at: '2026-10-18T10:00:00Z',
  source_at: null,
  created_at: '2026-10-17T10:00:00Z',
  closed_at: null,
  state_reason: '',
  updated_at: '2026-10-18T10:00:00Z',
  ...over,
})

export const asset = (over: Partial<EmergingThreatAsset> = {}): EmergingThreatAsset => ({
  asset_id: 'as1',
  asset_name: 'web-01',
  asset_type: 'host',
  tier: 'confirmed',
  confidence: 90,
  internet_facing: true,
  criticality: 'high',
  product: 'widget',
  version_seen: '1.2.3',
  finding_id: 'f1',
  finding_status: 'new',
  task_id: '',
  ...over,
})

export const service = (
  label: string,
  over: Partial<EmergingThreatAsset> = {}
): EmergingThreatHostService => ({
  ...asset({ asset_type: 'service', finding_id: '', finding_status: '', ...over }),
  label,
})

/** A host row; its values are what the API derives from the services. */
export const host = (
  name: string,
  services: EmergingThreatHostService[],
  over: Partial<EmergingThreatHost> = {}
): EmergingThreatHost => ({
  host: name,
  asset_id: '',
  internet_facing: services.some((s) => s.internet_facing),
  criticality: services[0]?.criticality ?? '',
  products: [...new Set(services.map((s) => s.product).filter(Boolean))],
  versions: [...new Set(services.map((s) => s.version_seen).filter(Boolean))],
  services,
  ...over,
})

export const detail = (over: Partial<EmergingThreatDetail> = {}): EmergingThreatDetail => ({
  ...summary(),
  recommended_action: 'patch_now',
  description: 'A <b>bad</b> bug',
  cvss_score: 9.8,
  published_at: '2026-10-16T00:00:00Z',
  kev_date_added: '2026-10-18',
  state_note: '',
  state_changed_at: null,
  suppressed_until: null,
  can_suppress: true,
  assets: [asset()],
  asset_groups: [],
  timeline: [
    {
      kind: 'severity_up',
      at: '2026-10-18T09:00:00Z',
      source_at: null,
      detail: { from: 'high', to: 'critical' },
    },
  ],
  ...over,
})
