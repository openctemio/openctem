'use client'

import { ExternalLink } from 'lucide-react'
import { useDocsHref } from '@/context/brand-provider'
import { useTranslation } from '@/context/i18n-provider'
import { docsUrl, type DocsTopic } from '@/lib/docs-links'
import { cn } from '@/lib/utils'

/**
 * The one way to send a reader to the documentation from a description, hint
 * or dialog (UI rules v2, R10): the words "Learn more", once per section or
 * dialog, at the end of its text. The target is a DOCS entry, never a URL, so
 * CI checks every page and anchor it can open (scripts/check_docs_links.py).
 */
export function LearnMoreLink({ topic, className }: { topic: DocsTopic; className?: string }) {
  const { t } = useTranslation()
  const docsHref = useDocsHref()
  return (
    <a
      href={docsHref(docsUrl(topic))}
      target="_blank"
      rel="noopener noreferrer"
      data-slot="learn-more-link"
      className={cn(
        'inline-flex items-center gap-0.5 whitespace-nowrap text-primary underline-offset-4 hover:underline focus-visible:underline',
        className
      )}
    >
      {t('common.learnMore', 'Learn more')}
      <ExternalLink aria-hidden="true" className="size-3" />
      <span className="sr-only"> {t('common.link.opensInNewTab', '(opens in a new tab)')}</span>
    </a>
  )
}
