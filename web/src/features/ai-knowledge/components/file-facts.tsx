'use client'

import type { ReactNode } from 'react'

import { Button } from '@/components/ui/button'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { useTranslation } from '@/context/i18n-provider'
import { toDisplayText } from '@/lib/untrusted-text'

import { restrictedSpreads } from '../lib/file-state'
import {
  useKnowledgeReaders,
  type KnowledgeFile,
  type KnowledgeSource,
} from '../api/use-ai-knowledge'

/** What AI reads of a file now. */
function reads(
  t: ReturnType<typeof useTranslation>['t'],
  file: KnowledgeFile | undefined,
  folder: KnowledgeSource | undefined
): string {
  if (folder?.status === 'disabled')
    return t('settings.ai.knowledge.facts.off', 'The folder is off, AI reads nothing in it')
  if (!file?.in_use) return t('settings.ai.knowledge.facts.none', 'No AI reads this yet')
  return file.draft || file.waiting
    ? t(
        'settings.ai.knowledge.facts.still',
        'AI still reads version {version} until this is approved',
        {
          version: file.in_use.version,
        }
      )
    : t('settings.ai.knowledge.facts.reads', 'AI reads version {version}', {
        version: file.in_use.version,
      })
}

/** The line under a text: saved, what AI reads, who reads, how large. */
export function FileFacts({
  file,
  folder,
  saved,
  limit,
}: {
  file?: KnowledgeFile
  folder?: KnowledgeSource
  saved?: ReactNode
  /** The size against the limit. */
  limit?: ReactNode
}) {
  const { t } = useTranslation()
  const { data: readers } = useKnowledgeReaders(folder?.id ?? null)
  return (
    // The end keeps clear of the round Ask button in the corner of the page.
    <div className="flex flex-wrap items-center gap-x-5 gap-y-0.5 border-t py-1.5 ps-4 pe-[max(1rem,calc(var(--corner-space,0px)-1rem))] text-dense text-muted-foreground">
      {saved}
      <span>{reads(t, file, folder)}</span>
      {folder?.data_class === 'restricted' && <span>{restrictedSpreads(t)}</span>}
      <span className="flex flex-wrap items-center gap-x-5 md:ms-auto">
        {readers?.length === 0 && (
          <span>{t('settings.ai.knowledge.facts.noReaders', 'No AI agent reads this folder')}</span>
        )}
        {readers && readers.length > 0 && (
          <Popover>
            <PopoverTrigger asChild>
              <Button variant="link" size="inline" className="font-normal">
                {t(
                  'settings.ai.knowledge.facts.readers',
                  '{count, plural, one {# AI agent reads this folder} other {# AI agents read this folder}}',
                  { count: readers.length }
                )}
              </Button>
            </PopoverTrigger>
            <PopoverContent side="top" className="max-h-64 overflow-auto">
              <ul className="grid gap-1 text-dense">
                {readers.map((r) => (
                  <li key={r.id} className="break-words">
                    {toDisplayText(r.name)}
                  </li>
                ))}
              </ul>
            </PopoverContent>
          </Popover>
        )}
        {limit}
      </span>
    </div>
  )
}
