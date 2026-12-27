'use client'

import { useState } from 'react'
import { toast } from 'sonner'

import { ConfirmDialog } from '@/components/confirm-dialog'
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
import { toDisplayText } from '@/lib/untrusted-text'

import { knowledge, type KnowledgeFile, type KnowledgeSource } from '../api/use-ai-knowledge'
import { readersNote, takesFiles } from '../lib/file-state'

/** Moving a file, with what that does to who may read it and to its approval. */
export function MoveDialog({
  file,
  folders,
  beforeMove,
  onClose,
  onMoved,
}: {
  file: KnowledgeFile
  folders: readonly KnowledgeSource[]
  /** Saves what is on the screen; false: it could not. */
  beforeMove?: () => Promise<boolean>
  onClose: () => void
  onMoved: () => void
}) {
  const { t } = useTranslation()
  const targets = folders.filter((f) => f.id !== file.source_id && takesFiles(f))
  const [to, setTo] = useState(targets[0]?.id ?? '')
  const target = targets.find((f) => f.id === to)
  const from = folders.find((f) => f.id === file.source_id)
  const consequences = target
    ? [
        t('settings.ai.knowledge.move.readers', 'May read it: {now}. Before: {before}', {
          now: readersNote(t, target),
          before: from ? readersNote(t, from) : '',
        }),
        file.in_use
          ? t('settings.ai.knowledge.move.stops', 'AI stops reading it until it is approved there')
          : t('settings.ai.knowledge.move.waits', 'It still needs approval there'),
        ...(target.data_class === 'restricted'
          ? [t('settings.ai.knowledge.move.sensitive', 'Its text counts as sensitive')]
          : []),
      ]
    : []
  return (
    <ConfirmDialog
      open
      onOpenChange={(o) => !o && onClose()}
      title={t('settings.ai.knowledge.move.title', 'Move this file?')}
      desc={toDisplayText(file.title)}
      confirmText={t('settings.ai.knowledge.move.action', 'Move')}
      disabled={!target}
      consequences={consequences}
      audited
      handleConfirm={async () => {
        try {
          if (beforeMove && !(await beforeMove())) return onClose()
          await knowledge.move(file.id, to)
          toast.success(t('settings.ai.knowledge.move.done', 'Moved'))
          onMoved()
          onClose()
        } catch (err) {
          toast.error(getErrorMessage(err))
        }
      }}
    >
      <div className="grid gap-2">
        <Label id="move-to">{t('settings.ai.knowledge.move.to', 'Folder')}</Label>
        {targets.length === 0 ? (
          // empty-state-ok: a hint in place of the choice, inside a form
          <p className="text-body text-muted-foreground">
            {t('settings.ai.knowledge.move.none', 'There is no other folder to move it to.')}
          </p>
        ) : (
          <Select value={to} onValueChange={setTo}>
            <SelectTrigger aria-labelledby="move-to">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {targets.map((f) => (
                <SelectItem key={f.id} value={f.id}>
                  {toDisplayText(f.name)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        )}
      </div>
    </ConfirmDialog>
  )
}
