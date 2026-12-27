'use client'

import { FileText } from 'lucide-react'

import { useTranslation } from '@/context/i18n-provider'

import { TEMPLATE_IDS, type TemplateId } from '../lib/templates'

export function useTemplateLabels(): Record<TemplateId, { name: string; hint: string }> {
  const { t } = useTranslation()
  return {
    severity: {
      name: t('settings.ai.knowledge.template.severity', 'Severity rules'),
      hint: t(
        'settings.ai.knowledge.template.severityHint',
        'What is never lowered, and what often is'
      ),
    },
    exceptions: {
      name: t('settings.ai.knowledge.template.exceptions', 'Known exceptions'),
      hint: t(
        'settings.ai.knowledge.template.exceptionsHint',
        'What was accepted, why and until when'
      ),
    },
    libraries: {
      name: t('settings.ai.knowledge.template.libraries', 'Internal libraries'),
      hint: t(
        'settings.ai.knowledge.template.librariesHint',
        'What your own code protects against'
      ),
    },
    zones: {
      name: t('settings.ai.knowledge.template.zones', 'Network zones'),
      hint: t(
        'settings.ai.knowledge.template.zonesHint',
        'Which addresses are reachable from where'
      ),
    },
    windows: {
      name: t('settings.ai.knowledge.template.windows', 'Patch windows'),
      hint: t('settings.ai.knowledge.template.windowsHint', 'When each system may be changed'),
    },
  }
}

export function TemplateList({ onPick }: { onPick: (id: TemplateId) => void }) {
  const { t } = useTranslation()
  const labels = useTemplateLabels()
  return (
    <section
      className="@container"
      aria-label={t('settings.ai.knowledge.template.title', 'Start from a template')}
    >
      <p className="mb-2 text-dense text-muted-foreground">
        {t('settings.ai.knowledge.template.title', 'Start from a template')}
      </p>
      <ul className="grid gap-2 @sm:grid-cols-2 @2xl:grid-cols-3 @5xl:grid-cols-5">
        {TEMPLATE_IDS.map((id) => (
          <li key={id}>
            <button
              type="button"
              onClick={() => onPick(id)}
              className="flex h-full w-full cursor-pointer items-start gap-2 rounded-lg border bg-card p-3 text-start outline-none hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring"
            >
              <FileText aria-hidden className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
              <span className="grid gap-0.5">
                <span className="text-body font-medium">{labels[id].name}</span>
                <span className="text-cap text-muted-foreground">{labels[id].hint}</span>
              </span>
            </button>
          </li>
        ))}
      </ul>
    </section>
  )
}
