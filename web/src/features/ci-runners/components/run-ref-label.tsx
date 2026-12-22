'use client'

import { GitBranch, GitPullRequest, Tag } from 'lucide-react'

import { useTranslation } from '@/context/i18n-provider'

import type { RunRef } from '../lib/run-ref'

const ICONS = { pull_request: GitPullRequest, tag: Tag, branch: GitBranch }

/** The branch, pull request or tag a run scanned, with its icon. */
export function RunRefLabel({ value, pullRequest }: { value: RunRef; pullRequest?: string }) {
  const { t } = useTranslation()
  const Icon = ICONS[value.kind]
  return (
    <span className="flex min-w-0 items-center gap-1">
      <Icon className="size-3.5 shrink-0" aria-hidden />
      <span className="truncate" title={value.name}>
        {value.name}
      </span>
      {pullRequest && <span className="text-muted-foreground">#{pullRequest}</span>}
      {value.kind === 'tag' && (
        <span className="shrink-0 text-xs text-muted-foreground">{t('scans.ci.tag', 'Tag')}</span>
      )}
    </span>
  )
}
