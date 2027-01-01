'use client'

import { Tag } from '@/components/ui/tag'
import { useTranslation } from '@/context/i18n-provider'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { EmptyState, NameAndChips } from '@/features/shared'
import { cn } from '@/lib/utils'
import { formatPercent } from '@/lib/format-metric'
import { ChevronRight, ScanSearch } from 'lucide-react'
import type { ThreatModelSummary } from '../types'
import { formatDateTime } from '../lib/format-date'

interface ExistingModelsProps {
  models: ThreatModelSummary[]
  selectedId?: string | null
  onOpen: (id: string) => void
}

/** Previously generated threat models. Open one without regenerating. */
export function ExistingModels({ models, selectedId, onOpen }: ExistingModelsProps) {
  const { t, locale } = useTranslation()
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('threatModel.existing.title', 'Threat models')}</CardTitle>
      </CardHeader>
      <CardContent>
        {models.length === 0 ? (
          <EmptyState
            icon={ScanSearch}
            title={t('threatModel.existing.emptyTitle', 'No threat models yet')}
            description={t(
              'threatModel.existing.emptyDescription',
              'Generate one from a crown-jewel scope above to get started.'
            )}
            card={false}
          />
        ) : (
          <ul className="divide-y">
            {models.map((m) => {
              return (
                <li key={m.id}>
                  <button
                    type="button"
                    onClick={() => onOpen(m.id)}
                    className={cn(
                      'hover:bg-muted/50 flex w-full items-center gap-4 rounded-md px-2 py-3 text-start transition-colors',
                      selectedId === m.id && 'bg-muted'
                    )}
                  >
                    {/* The counts follow the name while it fits beside them and
                        move under it otherwise: the name is never cut for them. */}
                    <NameAndChips
                      className="flex-1"
                      chipsAtEnd
                      name={
                        <div className="min-w-0">
                          <p className="truncate font-medium">{m.name}</p>
                          <p className="text-muted-foreground text-xs">
                            {t('threatModel.generatedWithVersion', 'Generated {date}, {version}', {
                              date: formatDateTime(m.generated_at, locale),
                              version: m.technique_dataset_version,
                            })}
                          </p>
                        </div>
                      }
                      chips={
                        <>
                          {m.threats_open > 0 && (
                            <Tag
                              label={t('threatModel.existing.open', '{n} open', {
                                n: m.threats_open,
                              })}
                            />
                          )}
                          <Badge variant="secondary">
                            {t(
                              'threatModel.existing.threats',
                              '{n, plural, one {# threat} other {# threats}}',
                              { n: m.threats_total }
                            )}
                          </Badge>
                          <span className="text-muted-foreground min-w-24 text-end text-sm whitespace-nowrap tabular-nums">
                            {t('threatModel.existing.covered', '{pct} covered', {
                              pct: formatPercent(m.coverage_pct),
                            })}
                          </span>
                        </>
                      }
                    />
                    <ChevronRight className="text-muted-foreground h-4 w-4 shrink-0" />
                  </button>
                </li>
              )
            })}
          </ul>
        )}
      </CardContent>
    </Card>
  )
}
