'use client'

import { useState } from 'react'
import { Trash2 } from 'lucide-react'
import { toast } from 'sonner'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { RelativeTime } from '@/features/shared'
import { EmptyState } from '@/features/shared/components/empty-state'
import { getErrorMessage } from '@/lib/api/error-handler'
import { cn } from '@/lib/utils'
import { deleteAllConversations, deleteConversation, useConversations } from '../api/use-assistant'
import type { AssistantConversation } from '../types'

/** The person's earlier conversations: open one, delete one, delete all. */
export function ConversationList({
  current,
  onOpen,
  onDeleted,
}: {
  current: string | null
  onOpen: (id: string) => void
  /** The deleted conversation, or undefined when all were. */
  onDeleted: (id?: string) => void
}) {
  const { t } = useTranslation()
  const { data, error, isLoading, size, setSize, mutate } = useConversations(true)
  const [target, setTarget] = useState<AssistantConversation | 'all' | null>(null)
  const [deleting, setDeleting] = useState(false)
  const items = data?.flatMap((p) => p.items) ?? []
  const more = !!data?.at(-1)?.next_cursor

  const remove = async () => {
    if (!target) return
    setDeleting(true)
    try {
      if (target === 'all') await deleteAllConversations()
      else await deleteConversation(target.id)
      onDeleted(target === 'all' ? undefined : target.id)
      await mutate()
      setTarget(null)
    } catch (err) {
      toast.error(getErrorMessage(err))
    } finally {
      setDeleting(false)
    }
  }

  if (isLoading) {
    return (
      <div className="space-y-2" aria-hidden>
        <Skeleton className="h-11 w-full" />
        <Skeleton className="h-11 w-full" />
      </div>
    )
  }
  if (error && !data) {
    return <p className="text-sm text-destructive">{getErrorMessage(error)}</p>
  }
  if (items.length === 0) {
    return <EmptyState title={t('assistant.noConversations', 'No conversations yet')} />
  }
  return (
    <div className="space-y-4">
      <ul className="-mx-2" data-testid="assistant-conversations">
        {items.map((c) => (
          <li key={c.id} className="flex items-center gap-1 rounded-md hover:bg-hov">
            <button
              type="button"
              aria-current={c.id === current ? 'true' : undefined}
              className={cn(
                'flex min-h-11 min-w-0 flex-1 flex-col justify-center rounded-md px-2 py-1 text-start text-sm',
                c.id === current && 'font-medium'
              )}
              onClick={() => onOpen(c.id)}
            >
              <span dir="auto" className="w-full truncate">
                {c.title}
              </span>
              <span className="text-xs font-normal text-muted-foreground">
                <RelativeTime date={c.updated_at} />
              </span>
            </button>
            <Button
              variant="ghost"
              size="icon-sm"
              aria-label={t('assistant.deleteNamed', 'Delete {title}', { title: c.title })}
              title={t('common.delete', 'Delete')}
              onClick={() => setTarget(c)}
            >
              <Trash2 aria-hidden />
            </Button>
          </li>
        ))}
      </ul>
      <div className="flex flex-wrap items-center gap-2">
        {more && (
          <Button variant="outline" size="sm" onClick={() => void setSize(size + 1)}>
            {t('assistant.older', 'Show older')}
          </Button>
        )}
        <Button
          variant="ghost"
          size="sm"
          className={more ? undefined : '-ms-2.5'}
          onClick={() => setTarget('all')}
        >
          {t('assistant.deleteAll', 'Delete all')}
        </Button>
      </div>
      <ConfirmDialog
        open={target !== null}
        onOpenChange={(open) => !open && setTarget(null)}
        title={
          target === 'all'
            ? t('assistant.deleteAllTitle', 'Delete all your conversations?')
            : t('assistant.deleteTitle', 'Delete this conversation?')
        }
        desc={t('assistant.deleteDesc', 'This cannot be undone.')}
        confirmText={t('common.delete', 'Delete')}
        destructive
        isLoading={deleting}
        handleConfirm={() => void remove()}
      />
    </div>
  )
}
