'use client'

import { useMemo } from 'react'
import { Main } from '@/components/layout'
import { ErrorState } from '@/features/shared/components/error-state'
import { PageHeader, PageStack, MetricStrip } from '@/features/shared'
import { SEVERITY_DOT_COLORS } from '@/lib/severity-colors'
import { CRITICALITY_DOT_COLORS } from '@/lib/criticality-colors'
import { useUrlFilter } from '@/hooks/use-url-param'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { SignalChip } from '@/components/ui/signal-chip'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { RefreshCw } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import {
  usePentestTechniqueCounts,
  type FindingTechniqueCount,
} from '@/features/pentest/api/use-pentest-api'
import {
  useSimulationTechniqueCounts,
  type SimulationTechniqueCount,
} from '@/features/simulation/api/use-simulation-api'
import { useTenantModules } from '@/features/integrations/api/use-tenant-modules'
import {
  MITRE_TACTICS,
  OWASP_TO_MITRE,
  findMitreTactic,
  getMitreTechnique,
  getMitreTacticForTechnique,
  type MitreTactic,
} from '@/features/pentest/lib/mitre-attack'
import { formatPercent } from '@/lib/format-metric'

// ============================================
// Types
// ============================================

interface TechniqueCell {
  techniqueId: string
  techniqueName: string
  tacticId: string
  findingCount: number
  simulationCount: number
  bypassed: number
  detected: number
  severities: string[]
}

type CoverageSource = 'all' | 'pentest' | 'simulation'

// ============================================
// Coverage computation
// ============================================

/** The matrix column of a simulation: its tactic (slug, id or name), else its technique's. */
function simulationTactic(sim: SimulationTechniqueCount): MitreTactic | undefined {
  if (!sim.technique_id) return undefined
  return findMitreTactic(sim.tactic) ?? getMitreTacticForTechnique(sim.technique_id)
}

function buildCoverageMap(
  findings: FindingTechniqueCount[],
  simulations: SimulationTechniqueCount[],
  source: CoverageSource
): Map<string, TechniqueCell> {
  const map = new Map<string, TechniqueCell>()

  const upsert = (
    tacticId: string,
    techniqueId: string,
    techniqueName: string,
    patch: Partial<TechniqueCell>
  ) => {
    const key = `${tacticId}::${techniqueId}`
    const existing = map.get(key) ?? {
      techniqueId,
      techniqueName,
      tacticId,
      findingCount: 0,
      simulationCount: 0,
      bypassed: 0,
      detected: 0,
      severities: [],
    }
    map.set(key, {
      ...existing,
      findingCount: existing.findingCount + (patch.findingCount ?? 0),
      simulationCount: existing.simulationCount + (patch.simulationCount ?? 0),
      bypassed: existing.bypassed + (patch.bypassed ?? 0),
      detected: existing.detected + (patch.detected ?? 0),
      severities: patch.severities
        ? [...existing.severities, ...patch.severities]
        : existing.severities,
    })
  }

  // Map pentest findings. Prefer the explicit ATT&CK technique the analyst
  // tagged on the finding; only fall back to fuzzy OWASP → MITRE inference when
  // no explicit technique is set.
  if (source === 'all' || source === 'pentest') {
    for (const finding of findings) {
      if (finding.technique_id) {
        const tactic = getMitreTacticForTechnique(finding.technique_id)
        const tech = getMitreTechnique(finding.technique_id)
        if (tactic) {
          upsert(tactic.id, finding.technique_id, tech?.name ?? finding.technique_id, {
            findingCount: finding.count,
            severities: [finding.severity || 'info'],
          })
          continue
        }
        // Explicit technique not in our catalogue — fall through to OWASP inference.
      }

      const owasp = finding.owasp_category
      if (!owasp) continue
      // Find best matching OWASP key
      const owaspKey =
        Object.keys(OWASP_TO_MITRE).find((k) =>
          owasp.toLowerCase().includes(k.split(':')[0].toLowerCase().replace('a0', 'a'))
        ) ?? owasp
      const mappings = OWASP_TO_MITRE[owaspKey] ?? []
      for (const m of mappings) {
        upsert(m.tacticId, m.techniqueId, m.techniqueName, {
          findingCount: finding.count,
          severities: [finding.severity || 'info'],
        })
      }
    }
  }

  // Map simulations via direct mitre_technique_id
  if (source === 'all' || source === 'simulation') {
    for (const sim of simulations) {
      const tactic = simulationTactic(sim)
      // One that never ran, or whose run sent nothing, has exercised nothing.
      if (!tactic || !sim.last_result || sim.last_result === 'expected') continue
      upsert(tactic.id, sim.technique_id, sim.technique_name || sim.technique_id, {
        simulationCount: sim.count,
        bypassed: sim.last_result === 'bypassed' ? sim.count : 0,
        detected: sim.last_result === 'detected' || sim.last_result === 'prevented' ? sim.count : 0,
      })
    }
  }

  return map
}

// Heat colours come from the shared severity / criticality scales (the
// "detected" state borrows criticality-low, the scale's reassuring end) rather
// than page-local palette literals.
const HEAT = {
  none: 'bg-muted/30 hover:bg-muted/50',
  lowMed: `${SEVERITY_DOT_COLORS.low} opacity-80 hover:opacity-100`,
  high: `${SEVERITY_DOT_COLORS.high} opacity-80 hover:opacity-100`,
  critical: `${SEVERITY_DOT_COLORS.critical} opacity-80 hover:opacity-100`,
  partial: `${SEVERITY_DOT_COLORS.medium} opacity-80 hover:opacity-100`,
  detected: `${CRITICALITY_DOT_COLORS.low} opacity-80 hover:opacity-100`,
}

function getCellColor(cell: TechniqueCell | undefined): string {
  if (!cell) return HEAT.none
  const total = cell.findingCount + cell.simulationCount
  if (total === 0) return HEAT.none

  // If any simulations: use detection outcome
  if (cell.simulationCount > 0) {
    const detectionRate = cell.detected / cell.simulationCount
    if (cell.bypassed > 0 && cell.detected === 0) return HEAT.critical
    if (detectionRate >= 0.8) return HEAT.detected
    if (detectionRate >= 0.5) return HEAT.partial
    return HEAT.high
  }

  // Pentest findings only: severity-based
  const hasCritical = cell.severities.includes('critical')
  const hasHigh = cell.severities.includes('high')
  if (hasCritical) return HEAT.critical
  if (hasHigh) return HEAT.high
  return HEAT.lowMed
}

function getCellTextColor(cell: TechniqueCell | undefined): string {
  if (!cell) return 'text-muted-foreground'
  const total = cell.findingCount + cell.simulationCount
  if (total === 0) return 'text-muted-foreground'
  return 'text-white'
}

// ============================================
// Sub-components
// ============================================

function LegendItem({ color, label }: { color: string; label: string }) {
  return (
    <div className="flex items-center gap-1.5">
      <div className={`h-3 w-3 rounded-sm ${color}`} />
      <span className="text-muted-foreground text-xs">{label}</span>
    </div>
  )
}

function HeatmapCell({ cell }: { cell: TechniqueCell | undefined; tacticId: string }) {
  const { t } = useTranslation()
  const bgColor = getCellColor(cell)
  const textColor = getCellTextColor(cell)
  const total = cell ? cell.findingCount + cell.simulationCount : 0

  if (!cell) {
    return (
      <div
        className={`h-8 w-full rounded-sm border border-border/30 ${bgColor} transition-colors`}
      />
    )
  }

  return (
    <TooltipProvider delayDuration={200}>
      <Tooltip>
        <TooltipTrigger asChild>
          <div
            className={`flex h-8 w-full cursor-default items-center justify-center rounded-sm border border-border/30 ${bgColor} transition-colors`}
          >
            <span className={`text-xs font-semibold ${textColor}`}>{total}</span>
          </div>
        </TooltipTrigger>
        <TooltipContent side="top" className="max-w-xs">
          <div className="space-y-1 text-sm">
            <p className="font-semibold">{cell.techniqueName}</p>
            <p className="text-muted-foreground font-mono text-xs">{cell.techniqueId}</p>
            <div className="flex flex-wrap gap-2 pt-1">
              {cell.findingCount > 0 && (
                <span className="text-xs">
                  {cell.findingCount === 1
                    ? t('validation.attackCoverage.findingCount', '{count} pentest finding', {
                        count: cell.findingCount,
                      })
                    : t(
                        'validation.attackCoverage.findingCount_other',
                        '{count} pentest findings',
                        {
                          count: cell.findingCount,
                        }
                      )}
                </span>
              )}
              {cell.simulationCount > 0 && (
                <>
                  <span className="text-muted-foreground text-xs">|</span>
                  <span className="text-xs">
                    {t(
                      'validation.attackCoverage.detectedBypassed',
                      '{detected} detected, {bypassed} bypassed',
                      {
                        detected: cell.detected,
                        bypassed: cell.bypassed,
                      }
                    )}
                  </span>
                </>
              )}
            </div>
            {cell.severities.length > 0 && (
              <div className="flex flex-wrap gap-1 pt-1">
                {[...new Set(cell.severities)].map((sev) => (
                  <Badge key={sev} variant="outline" className="text-xs capitalize">
                    {t(`severity.${sev}`, sev)}
                  </Badge>
                ))}
              </div>
            )}
          </div>
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  )
}

// ============================================
// Per-tactic column
// ============================================

// Techniques grouped by tactic (static — derived from OWASP_TO_MITRE + simulation data)
const TACTIC_TECHNIQUES: Record<string, { id: string; name: string }[]> = (() => {
  const result: Record<string, { id: string; name: string }[]> = {}
  for (const tactic of MITRE_TACTICS) {
    result[tactic.id] = []
  }
  for (const mappings of Object.values(OWASP_TO_MITRE)) {
    for (const m of mappings) {
      const existing = result[m.tacticId]
      if (existing && !existing.find((t) => t.id === m.techniqueId)) {
        existing.push({ id: m.techniqueId, name: m.techniqueName })
      }
    }
  }
  return result
})()

// ============================================
// Main page
// ============================================

function LoadingSkeleton() {
  return (
    <Main>
      <PageStack>
        <Skeleton className="h-8 w-72" />
        <Skeleton className="h-4 w-96 max-w-full" />
        <Skeleton className="h-16 rounded-xl" />
        <Skeleton className="h-96 rounded-xl" />
      </PageStack>
    </Main>
  )
}

export default function MitreCoveragePage() {
  const { t } = useTranslation()
  // The source filter lives in the URL so a view can be linked.
  const [sourceParam, setSourceParam] = useUrlFilter('source', 'all')
  const source: CoverageSource =
    sourceParam === 'pentest' || sourceParam === 'simulation' ? sourceParam : 'all'

  // Attack simulation is a separate module. When it is off for the tenant this
  // page still works from pentest findings alone — skip the simulations fetch
  // (which would 403) and hide the simulation-only source.
  const { moduleIds } = useTenantModules()
  const simulationEnabled = moduleIds.includes('attack_simulation')

  const {
    data: findingsData,
    isLoading: loadingFindings,
    error: findingsError,
    mutate: refreshFindings,
  } = usePentestTechniqueCounts()
  const {
    data: simsData,
    isLoading: loadingSims,
    error: simsError,
    mutate: refreshSims,
  } = useSimulationTechniqueCounts(simulationEnabled)

  const isLoading = loadingFindings || loadingSims

  const findings = useMemo(() => findingsData?.data ?? [], [findingsData])
  const simulations = useMemo(() => simsData?.data ?? [], [simsData])

  const coverageMap = useMemo(
    () => buildCoverageMap(findings, simulations, source),
    [findings, simulations, source]
  )

  // Build enriched tactic techniques (include simulation- and finding-sourced techniques)
  const enrichedTacticTechniques = useMemo(() => {
    const result: Record<string, { id: string; name: string }[]> = {}
    for (const tactic of MITRE_TACTICS) {
      result[tactic.id] = [...(TACTIC_TECHNIQUES[tactic.id] ?? [])]
    }
    const addTechnique = (tacticId: string, id: string, name: string) => {
      const list = result[tacticId]
      if (list && !list.find((t) => t.id === id)) list.push({ id, name })
    }
    // Add finding-explicit techniques not already in the map
    for (const finding of findings) {
      if (!finding.technique_id) continue
      const tactic = getMitreTacticForTechnique(finding.technique_id)
      if (!tactic) continue
      const tech = getMitreTechnique(finding.technique_id)
      addTechnique(tactic.id, finding.technique_id, tech?.name ?? finding.technique_id)
    }
    // Add simulation techniques not already in the map
    for (const sim of simulations) {
      const tactic = simulationTactic(sim)
      if (!tactic) continue
      addTechnique(tactic.id, sim.technique_id, sim.technique_name || sim.technique_id)
    }
    return result
  }, [simulations, findings])

  // Stats
  const stats = useMemo(() => {
    let covered = 0
    let totalTechniques = 0
    let bypassed = 0
    let detected = 0

    for (const tactic of MITRE_TACTICS) {
      const techniques = enrichedTacticTechniques[tactic.id] ?? []
      totalTechniques += techniques.length
      for (const tech of techniques) {
        const cell = coverageMap.get(`${tactic.id}::${tech.id}`)
        if (cell && cell.findingCount + cell.simulationCount > 0) {
          covered++
        }
      }
    }
    // Counted from the simulations, not the matrix: one whose technique has no
    // column here still ran.
    for (const sim of source === 'pentest' ? [] : simulations) {
      if (sim.last_result === 'bypassed') bypassed += sim.count
      if (sim.last_result === 'detected' || sim.last_result === 'prevented') detected += sim.count
    }

    const coverage = totalTechniques > 0 ? (covered / totalTechniques) * 100 : 0
    return { covered, totalTechniques, coverage, bypassed, detected }
  }, [coverageMap, enrichedTacticTechniques, simulations, source])

  const handleRefresh = () => {
    void refreshFindings()
    void refreshSims()
  }

  if (isLoading) return <LoadingSkeleton />

  // Coverage drawn from a source that failed to load would read as "nothing
  // exercised yet", so a failed read replaces the heatmap, not just the strip.
  const loadError =
    (findingsError && !findingsData) || (simulationEnabled && simsError && !simsData)
  if (loadError) {
    return (
      <Main>
        <PageStack>
          <PageHeader title={t('validation.attackCoverage.title', 'ATT&CK coverage')} />
          <ErrorState
            title={t('validation.attackCoverage.errorTitle', 'ATT&CK coverage')}
            error={findingsError ?? simsError}
            onRetry={handleRefresh}
          />
        </PageStack>
      </Main>
    )
  }

  return (
    <Main>
      <PageStack>
        <PageHeader
          title={t('validation.attackCoverage.title', 'ATT&CK coverage')}
          description={
            simulationEnabled
              ? t(
                  'validation.attackCoverage.descSim',
                  'Which ATT&CK techniques your pentest findings and attack simulations have exercised.'
                )
              : t(
                  'validation.attackCoverage.descPentest',
                  'Which ATT&CK techniques your pentest findings have exercised.'
                )
          }
        >
          <Button iconOnlyBelow="sm" variant="outline" size="sm" onClick={handleRefresh}>
            <RefreshCw className="h-4 w-4 sm:me-2" />
            <span className="sr-only sm:not-sr-only">
              {t('validation.attackCoverage.refresh', 'Refresh')}
            </span>
          </Button>
        </PageHeader>

        {/* metric-error-ok: a failed read returned the error state above, before this strip */}
        <MetricStrip
          items={[
            {
              key: 'findings',
              label: t('validation.attackCoverage.stat.findings', 'Pentest findings'),
              value: findingsData?.total ?? 0,
              href: '/findings?source=pentest',
            },
            ...(simulationEnabled
              ? [
                  {
                    key: 'bypassed',
                    label: t('validation.attackCoverage.stat.bypassed', 'Simulations bypassed'),
                    value: stats.bypassed,
                    tone: 'danger' as const,
                    href: '/attack-simulation?show=bypassed',
                  },
                  {
                    key: 'detected',
                    label: t('validation.attackCoverage.stat.detected', 'Simulations detected'),
                    value: stats.detected,
                    href: '/attack-simulation?show=caught',
                  },
                ]
              : []),
          ]}
        />

        <Card>
          <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3 space-y-0">
            <div className="min-w-0 space-y-1.5">
              <CardTitle>{t('validation.attackCoverage.matrixTitle', 'ATT&CK matrix')}</CardTitle>
              <CardDescription>
                {t(
                  'validation.attackCoverage.matrixSummary',
                  '{covered} of {total} techniques covered, {pct} coverage. Each cell is a technique; its colour shows coverage and severity.',
                  {
                    covered: stats.covered,
                    total: stats.totalTechniques,
                    pct: formatPercent(stats.coverage),
                  }
                )}
              </CardDescription>
            </div>
            {simulationEnabled && (
              <Select value={source} onValueChange={setSourceParam}>
                <SelectTrigger
                  aria-label={t('validation.attackCoverage.sourceAria', 'Coverage source')}
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">
                    {t('validation.attackCoverage.source.all', 'All sources')}
                  </SelectItem>
                  <SelectItem value="pentest">
                    {t('validation.attackCoverage.source.pentest', 'Pentest only')}
                  </SelectItem>
                  <SelectItem value="simulation">
                    {t('validation.attackCoverage.source.simulation', 'Simulation only')}
                  </SelectItem>
                </SelectContent>
              </Select>
            )}
            <div className="flex w-full flex-wrap gap-x-4 gap-y-2">
              <LegendItem
                color={HEAT.none}
                label={t('validation.attackCoverage.legend.none', 'No coverage')}
              />
              <LegendItem
                color={HEAT.lowMed}
                label={t('validation.attackCoverage.legend.lowMed', 'Pentest finding (low/med)')}
              />
              <LegendItem
                color={HEAT.high}
                label={t('validation.attackCoverage.legend.high', 'Pentest finding (high)')}
              />
              <LegendItem
                color={HEAT.critical}
                label={t('validation.attackCoverage.legend.critical', 'Critical / bypassed')}
              />
              {simulationEnabled && (
                <>
                  <LegendItem
                    color={HEAT.partial}
                    label={t('validation.attackCoverage.legend.partial', 'Partially detected')}
                  />
                  <LegendItem
                    color={HEAT.detected}
                    label={t('validation.attackCoverage.legend.detected', 'Detected / prevented')}
                  />
                </>
              )}
            </div>
          </CardHeader>
          <CardContent>
            {/* One column per tactic (its header over its techniques). The
                columns wrap onto more lines when the card is narrow, so the
                matrix never scrolls sideways or cuts a tactic at the edge. */}
            <TechniqueGrid
              tactics={MITRE_TACTICS}
              enrichedTacticTechniques={enrichedTacticTechniques}
              coverageMap={coverageMap}
            />
          </CardContent>
        </Card>

        {/* Detail table — covered techniques */}
        {coverageMap.size > 0 && (
          <Card>
            <CardHeader>
              <CardTitle>
                {t('validation.attackCoverage.coveredTitle', 'Covered techniques')}
              </CardTitle>
              <CardDescription>
                {t(
                  'validation.attackCoverage.coveredDesc',
                  'Techniques with at least one finding or simulation result.'
                )}
              </CardDescription>
            </CardHeader>
            <CardContent>
              <div className="divide-y divide-border">
                {[...coverageMap.values()]
                  .filter((c) => c.findingCount + c.simulationCount > 0)
                  .sort(
                    (a, b) =>
                      b.findingCount + b.simulationCount - (a.findingCount + a.simulationCount)
                  )
                  .map((cell) => {
                    const tactic = MITRE_TACTICS.find((t) => t.id === cell.tacticId)
                    return (
                      <div
                        key={`${cell.tacticId}::${cell.techniqueId}`}
                        className="flex flex-wrap items-center justify-between gap-2 py-2"
                      >
                        <div className="flex min-w-0 items-center gap-3">
                          <span className="text-muted-foreground font-mono text-xs w-16 shrink-0">
                            {cell.techniqueId}
                          </span>
                          <div className="min-w-0">
                            <p className="text-sm font-medium truncate">{cell.techniqueName}</p>
                            <p className="text-muted-foreground text-xs truncate">{tactic?.name}</p>
                          </div>
                        </div>
                        <div className="flex flex-wrap items-center gap-2">
                          {cell.findingCount > 0 && (
                            <Badge variant="outline" className="text-xs">
                              {cell.findingCount === 1
                                ? t('validation.attackCoverage.badgeFinding', '{count} finding', {
                                    count: cell.findingCount,
                                  })
                                : t(
                                    'validation.attackCoverage.badgeFinding_other',
                                    '{count} findings',
                                    {
                                      count: cell.findingCount,
                                    }
                                  )}
                            </Badge>
                          )}
                          {cell.simulationCount > 0 && (
                            <>
                              {cell.detected > 0 && (
                                <Badge variant="secondary" className="tabular-nums">
                                  {t(
                                    'validation.attackCoverage.badgeDetected',
                                    '{count} detected',
                                    {
                                      count: cell.detected,
                                    }
                                  )}
                                </Badge>
                              )}
                              {cell.bypassed > 0 && (
                                <SignalChip tone="alert" alertText>
                                  {t(
                                    'validation.attackCoverage.badgeBypassed',
                                    '{count} bypassed',
                                    {
                                      count: cell.bypassed,
                                    }
                                  )}
                                </SignalChip>
                              )}
                            </>
                          )}
                          {cell.severities.length > 0 && (
                            <div className="flex gap-1">
                              {[...new Set(cell.severities)].map((sev) => (
                                <Badge key={sev} variant="outline" className="text-xs capitalize">
                                  {t(`severity.${sev}`, sev)}
                                </Badge>
                              ))}
                            </div>
                          )}
                        </div>
                      </div>
                    )
                  })}
              </div>
            </CardContent>
          </Card>
        )}
      </PageStack>
    </Main>
  )
}

// ============================================
// Tactic header
// ============================================

function TacticHeader({ tactic }: { tactic: MitreTactic }) {
  const { t } = useTranslation()
  const label = t(`validation.attackCoverage.tactic.${tactic.slug}`, tactic.name)
  return (
    <TooltipProvider delayDuration={300}>
      <Tooltip>
        {/* A tactic's name wraps between words, never inside one: a column
            is wide enough for the longest word ("Reconnaissance"), and every
            header has room for three lines so the cells under the headers of
            one line of columns start at the same height. */}
        <TooltipTrigger asChild>
          <div className="bg-primary/10 flex min-h-[3.25rem] items-center justify-center rounded px-1 py-0.5 text-center">
            <p className="text-primary text-xs leading-tight font-semibold break-words">{label}</p>
          </div>
        </TooltipTrigger>
        <TooltipContent>
          <p className="font-semibold">{label}</p>
          <p className="text-muted-foreground text-xs">{tactic.description}</p>
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  )
}

// ============================================
// Technique grid — renders rows across all tactics
// ============================================

function TechniqueGrid({
  tactics,
  enrichedTacticTechniques,
  coverageMap,
}: {
  tactics: MitreTactic[]
  enrichedTacticTechniques: Record<string, { id: string; name: string }[]>
  coverageMap: Map<string, TechniqueCell>
}) {
  return (
    <div className="grid grid-cols-[repeat(auto-fill,minmax(7.5rem,1fr))] gap-x-1 gap-y-3">
      {tactics.map((tactic) => (
        <div key={tactic.id} className="flex min-w-0 flex-col gap-1">
          <TacticHeader tactic={tactic} />
          {(enrichedTacticTechniques[tactic.id] ?? []).map((tech) => (
            <HeatmapCell
              key={tech.id}
              cell={coverageMap.get(`${tactic.id}::${tech.id}`)}
              tacticId={tactic.id}
            />
          ))}
        </div>
      ))}
    </div>
  )
}
