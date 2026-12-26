'use client'

import { useState } from 'react'

import { readTextFile } from '@/components/document-workspace/lib/read-text-files'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { useTranslation } from '@/context/i18n-provider'
import { getErrorMessage } from '@/lib/api/error-handler'
import { formatBytes } from '@/lib/format-metric'
import { toDisplayText } from '@/lib/untrusted-text'
import { cn } from '@/lib/utils'

import { knowledge, type KnowledgeFile, type KnowledgeSource } from '../api/use-ai-knowledge'

export const TEXT_FILE_ENDINGS = ['.md', '.txt'] as const

interface Result {
  name: string
  text?: string
  ok?: boolean
}

/** Adds chosen files as drafts, one after the other; each says what became of it. */
export function AddFilesDialog({
  chosen,
  folders,
  folderId,
  files,
  maxBytes,
  onClose,
  onAdded,
}: {
  chosen: File[]
  folders: readonly KnowledgeSource[]
  folderId: string
  files: readonly KnowledgeFile[]
  maxBytes: number
  onClose: () => void
  onAdded: () => void
}) {
  const { t } = useTranslation()
  const [to, setTo] = useState(folderId)
  const [results, setResults] = useState<Result[]>(chosen.map((f) => ({ name: f.name })))
  const [phase, setPhase] = useState<'ask' | 'adding' | 'done'>('ask')

  const why = (reason: string): string => {
    switch (reason) {
      case 'large':
        return t('settings.ai.knowledge.add.large', 'Larger than {limit}', {
          limit: formatBytes(maxBytes),
        })
      case 'notText':
        return t('settings.ai.knowledge.add.notText', 'Not UTF-8 text. Save it as UTF-8.')
      case 'empty':
        return t('settings.ai.knowledge.add.empty', 'The file is empty')
      case 'instructions':
        return t(
          'settings.ai.knowledge.add.instructions',
          'Not added. Files here are facts an AI looks up, not instructions it follows.'
        )
      default:
        return t('settings.ai.knowledge.add.kind', 'Only .md and .txt files')
    }
  }

  const addOne = async (file: File): Promise<Result> => {
    const read = await readTextFile(file, {
      extensions: TEXT_FILE_ENDINGS,
      maxBytes,
      refuse: (name) => (name.toLowerCase() === 'skill.md' ? 'instructions' : null),
    })
    if (!read.ok) return { name: read.name, ok: false, text: why(read.reason) }
    const known = files.find(
      (f) => f.source_id === to && f.title.toLowerCase() === read.name.toLowerCase()
    )
    try {
      if (known?.draft)
        return {
          name: read.name,
          ok: false,
          text: t('settings.ai.knowledge.add.hasDraft', 'This file has an open draft already'),
        }
      if (known) {
        await knowledge.saveDraft(known.id, 0, known.title, read.text)
        return {
          name: read.name,
          ok: true,
          text: t('settings.ai.knowledge.add.existing', 'Saved as a draft of the existing file'),
        }
      }
      await knowledge.createFile(to, read.name, read.text)
      return {
        name: read.name,
        ok: true,
        text: t('settings.ai.knowledge.add.saved', 'Saved as a draft'),
      }
    } catch (err) {
      return { name: read.name, ok: false, text: getErrorMessage(err) }
    }
  }

  const add = async () => {
    setPhase('adding')
    for (const [i, file] of chosen.entries()) {
      const r = await addOne(file)
      setResults((all) => all.map((x, n) => (n === i ? r : x)))
    }
    setPhase('done')
    onAdded()
  }

  return (
    <Dialog open onOpenChange={(o) => !o && phase !== 'adding' && onClose()}>
      <DialogContent size="md">
        <DialogHeader>
          <DialogTitle>
            {t(
              'settings.ai.knowledge.add.title',
              '{count, plural, one {Add # file} other {Add # files}}',
              {
                count: chosen.length,
              }
            )}
          </DialogTitle>
          <DialogDescription>
            {t(
              'settings.ai.knowledge.add.desc',
              'Each becomes a draft. AI reads none until approved.'
            )}
          </DialogDescription>
        </DialogHeader>
        <DialogBody className="grid gap-4">
          {phase === 'ask' && folders.length > 1 && (
            <div className="grid gap-2">
              <Label id="add-to">{t('settings.ai.knowledge.move.to', 'Folder')}</Label>
              <Select value={to} onValueChange={setTo}>
                <SelectTrigger aria-labelledby="add-to">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {folders.map((f) => (
                    <SelectItem key={f.id} value={f.id}>
                      {toDisplayText(f.name)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          )}
          <ul className="grid gap-1" aria-live="polite">
            {results.map((r, i) => (
              <li key={i} className="grid gap-0.5 border-b py-1.5 last:border-b-0">
                <span className="truncate text-body font-medium">{toDisplayText(r.name)}</span>
                {r.text && (
                  <span
                    className={cn('text-cap', r.ok ? 'text-muted-foreground' : 'text-destructive')}
                  >
                    {r.text}
                  </span>
                )}
              </li>
            ))}
          </ul>
        </DialogBody>
        <DialogFooter>
          {phase === 'done' ? (
            <Button onClick={onClose}>{t('settings.ai.knowledge.done', 'Done')}</Button>
          ) : (
            <>
              <Button variant="outline" disabled={phase === 'adding'} onClick={onClose}>
                {t('common.cancel', 'Cancel')}
              </Button>
              <Button disabled={phase === 'adding'} onClick={() => void add()}>
                {phase === 'adding'
                  ? t('settings.ai.knowledge.add.adding', 'Adding…')
                  : t('settings.ai.knowledge.add.action', 'Add files')}
              </Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
