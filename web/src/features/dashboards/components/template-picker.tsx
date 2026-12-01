'use client'

/**
 * "Start from a template": one card per template, in the order a reader
 * scans them (whole picture, leadership, program and remediation, then the
 * specialist views). A card says who it is for and what it answers; its
 * count is the widgets the organization can show: a widget whose module is
 * off is hidden on the dashboard (the widget catalog leaves its metric
 * out), so the card says so, and a template with nothing to show is left
 * out of the list.
 */

import { useMemo } from 'react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { useTranslation } from '@/context/i18n-provider'
import { CARD_GRID } from '@/features/shared'
import type { DashboardWidget } from '../api/dashboards.types'
import { useWidgetCatalog } from '../api/widget-spec'
import {
  DASHBOARD_TEMPLATES,
  templateAvailability,
  templateDescriptionKey,
  templateLayout,
  templateNameKey,
  type DashboardTemplate,
} from '../templates'

export interface TemplateChoice {
  name: string
  description: string
  layout: DashboardWidget[]
  columns: number
}

export function TemplatePicker({
  busy,
  onUse,
}: {
  busy?: boolean
  onUse: (choice: TemplateChoice) => void
}) {
  const { t } = useTranslation()
  const catalog = useWidgetCatalog()
  const offered = useMemo(
    () => (catalog.data ? new Set(catalog.data.metrics.map((m) => m.id)) : undefined),
    [catalog.data]
  )
  const cards = useMemo(
    () =>
      DASHBOARD_TEMPLATES.map((tpl) => ({ tpl, ...templateAvailability(tpl, offered) })).filter(
        (c) => c.shown > 0
      ),
    [offered]
  )

  const pick = (tpl: DashboardTemplate) =>
    onUse({
      name: t(templateNameKey(tpl.key), tpl.key),
      description: t(templateDescriptionKey(tpl.key), ''),
      layout: templateLayout(tpl, t),
      columns: tpl.columns,
    })

  return (
    <div className={`${CARD_GRID} gap-4`}>
      {cards.map(({ tpl, shown, hidden }) => (
        <Card key={tpl.key} className="flex flex-col" data-testid={`template-${tpl.key}`}>
          <CardHeader className="pb-2">
            <CardTitle className="text-base">{t(templateNameKey(tpl.key), tpl.key)}</CardTitle>
            <CardDescription>{t(templateDescriptionKey(tpl.key), '')}</CardDescription>
          </CardHeader>
          <CardContent className="mt-auto flex items-center justify-between gap-2">
            <span className="text-xs text-muted-foreground">
              {hidden > 0
                ? t(
                    'dashboards.manage.widgetCountHidden',
                    '{n} widgets ({hidden} hidden: their module is off)',
                    { n: shown, hidden }
                  )
                : t('dashboards.manage.widgetCount', '{n} widgets', { n: shown })}
            </span>
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={busy}
              aria-label={t('dashboards.manage.useTemplateNamed', 'Use template {name}', {
                name: t(templateNameKey(tpl.key), tpl.key),
              })}
              onClick={() => pick(tpl)}
            >
              {t('dashboards.manage.useTemplate', 'Use template')}
            </Button>
          </CardContent>
        </Card>
      ))}
    </div>
  )
}
