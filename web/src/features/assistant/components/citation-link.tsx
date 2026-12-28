'use client'

import type { ReactNode } from 'react'

import Link from '@/components/link'
import { useDocsHref } from '@/context/brand-provider'
import { DOCS_ORIGIN } from '@/lib/docs-links'
import { safeInternalHref } from '@/lib/safe-href'
import type { AssistantCitation } from '../types'

/**
 * A link to a cited record: a page of this console, or the documentation (a
 * new tab). The API builds the address from the record's type and id; any
 * other address is shown as text.
 */
export function CitationLink({
  citation,
  className,
  label,
  title,
  children,
}: {
  citation: AssistantCitation
  className?: string
  /** Accessible name when the visible text is only a number. */
  label?: string
  /** The same name on hover. */
  title?: string
  children: ReactNode
}) {
  const docsHref = useDocsHref()
  if (citation.type === 'help') {
    if (!citation.href.startsWith(`${DOCS_ORIGIN}/`)) return <span>{children}</span>
    return (
      <a
        href={docsHref(citation.href)}
        target="_blank"
        rel="noopener noreferrer"
        aria-label={label}
        title={title}
        className={className}
      >
        {children}
      </a>
    )
  }
  const href = safeInternalHref(citation.href)
  if (!href) return <span>{children}</span>
  return (
    <Link
      href={safeInternalHref(href) ?? '/'}
      aria-label={label}
      title={title}
      className={className}
    >
      {children}
    </Link>
  )
}
