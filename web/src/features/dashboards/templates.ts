/**
 * Dashboard templates as typed widget configs (templates.json). A template is
 * copied into a stored dashboard (personal, or organization for managers);
 * the copy is computed like any dashboard, in the scope of its kind. The API
 * test dashboard_templates_test.go validates every widget of templates.json
 * against the server's spec rules and catalog, so a template can never be
 * refused on save.
 */

import type { DashboardWidget } from './api/dashboards.types'
import raw from './templates.json'

export type TemplateKey =
  | 'ctem'
  | 'executive'
  | 'program'
  | 'remediation'
  | 'triage'
  | 'appsec'
  | 'surface'
  | 'intel'
  | 'operations'
  | 'compliance'

/**
 * One widget of a template. `title_key` names a widget whose filter narrows
 * its metric (code findings, findings past SLA): the copy stores the title in
 * the reader's language, since the metric's own name would mislead.
 */
export interface TemplateWidget extends Pick<
  DashboardWidget,
  'widget_type' | 'w' | 'h' | 'config'
> {
  title_key?: string
}

export interface DashboardTemplate {
  key: TemplateKey
  columns: number
  widgets: TemplateWidget[]
}

export const DASHBOARD_TEMPLATES = raw as DashboardTemplate[]

/** The template a person without any dashboard starts from: the CTEM story. */
export const DEFAULT_TEMPLATE: TemplateKey = 'ctem'

/** The metric of the CTEM loop widget. */
export const CTEM_LOOP_METRIC = 'ctem.loop'

export function templateByKey(key: TemplateKey): DashboardTemplate {
  return DASHBOARD_TEMPLATES.find((t) => t.key === key) ?? DASHBOARD_TEMPLATES[0]
}

/** Message keys of a template's name and description. */
export function templateNameKey(key: TemplateKey): string {
  return `dashboards.template.${key}.name`
}
export function templateDescriptionKey(key: TemplateKey): string {
  return `dashboards.template.${key}.description`
}

/** Message key of a template widget's own title. */
export function templateWidgetTitleKey(key: TemplateKey, titleKey: string): string {
  return `dashboards.template.${key}.widget.${titleKey}`
}

type Translate = (key: string, fallback?: string) => string

/**
 * The layout to store for a copy of the template (reading order). With `t`,
 * a widget that has its own title gets it in the reader's language.
 */
export function templateLayout(tpl: DashboardTemplate, t?: Translate): DashboardWidget[] {
  return tpl.widgets.map((w, i) => {
    const config: Record<string, unknown> = structuredClone(w.config ?? {})
    if (t && w.title_key) {
      const title = t(templateWidgetTitleKey(tpl.key, w.title_key), '')
      if (title) config.title = title
    }
    return { widget_type: w.widget_type, x: 0, y: i, w: w.w, h: w.h, config }
  })
}

/**
 * The template widgets the organization can show: a widget whose metric the
 * widget catalog leaves out (its module is off) is hidden on the dashboard,
 * so the picker says how many. Without a catalog yet, every widget counts.
 */
export function templateAvailability(
  tpl: DashboardTemplate,
  offered: ReadonlySet<string> | undefined
): { shown: number; hidden: number } {
  if (!offered) return { shown: tpl.widgets.length, hidden: 0 }
  let hidden = 0
  for (const w of tpl.widgets) {
    const metric = (w.config as { data?: { metric?: string } }).data?.metric
    if (metric && !offered.has(metric)) hidden++
  }
  return { shown: tpl.widgets.length - hidden, hidden }
}
