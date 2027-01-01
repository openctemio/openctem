'use client'

import { useTranslation } from '@/context/i18n-provider'
import { useFormatList } from '@/lib/format-list'
import { toDisplayText } from '@/lib/untrusted-text'
import { useAIRunSources } from '../api/use-ai-agents'

/**
 * The knowledge an AI run read: the names the reader may see, and how many they may
 * not (API docs: architecture/ai-knowledge.md). A name is left out by the server;
 * without the number the list would look complete.
 */
export function RunSources({ runId }: { runId: string }) {
  const { t } = useTranslation()
  const formatList = useFormatList()
  const { data } = useAIRunSources(runId)
  const sources = data?.knowledge ?? []
  if (sources.length === 0) return null
  const names = [
    ...new Set(
      sources
        .filter((s) => !s.restricted && !s.deleted)
        .map((s) => toDisplayText(s.document_title || s.source_name || '', 120))
        .filter(Boolean)
    ),
  ]
  // One text can give several excerpts; its version tells them apart.
  const count = (list: typeof sources) => new Set(list.map((s) => s.version_digest)).size
  const hidden = count(sources.filter((s) => s.restricted))
  const deleted = count(sources.filter((s) => s.deleted && !s.restricted))
  return (
    <p className="text-sm">
      <span className="font-medium">{t('findings.aiReview.sources', 'Knowledge used')}</span>{' '}
      <span className="text-muted-foreground">
        {formatList([
          ...names,
          hidden > 0 &&
            t(
              'findings.aiReview.sourcesHidden',
              '{count, plural, one {# source you cannot open} other {# sources you cannot open}}',
              { count: hidden }
            ),
          deleted > 0 &&
            t(
              'findings.aiReview.sourcesDeleted',
              '{count, plural, one {# deleted source} other {# deleted sources}}',
              { count: deleted }
            ),
        ])}
      </span>
    </p>
  )
}
