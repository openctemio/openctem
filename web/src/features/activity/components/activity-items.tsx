'use client'

/**
 * The rows of an activity feed. Signal vs noise: a person's comment is a card
 * (avatar, name, time, body, reactions); everything else is one compact line
 * with a small icon; a run of system events folds into one row.
 *
 * Comment bodies are user text: they render through the sanitised
 * MarkdownPreview only (no raw HTML; unsafe link schemes become "#").
 * Attachment names are text; their links go through SafeExternalLink.
 */

import { useEffect, useRef, useState } from 'react'
import {
  Bot,
  ChevronDown,
  Copy,
  Eye,
  Layers,
  Link2,
  Lock,
  MoreHorizontal,
  Paperclip,
  Pencil,
  RotateCcw,
  SmilePlus,
  Trash2,
  Users,
  X,
} from 'lucide-react'
import { toast } from 'sonner'
import { Avatar, AvatarFallback } from '@/components/ui/avatar'
import { Button } from '@/components/ui/button'
import { Tag } from '@/components/ui/tag'
import { ActionMenu, type ActionMenuEntry } from '@/components/ui/action-menu'
import { MarkdownPreview } from '@/components/ui/markdown-editor'
import { Textarea } from '@/components/ui/textarea'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { copyToClipboard } from '@/lib/clipboard'
import { getErrorMessage } from '@/lib/api/error-handler'
import { SafeExternalLink } from '@/components/safe-external-link'
import { cn } from '@/lib/utils'
import type { ActivityActor, ActivityCommentItem, ActivityEventItem, ActivityTone } from '../types'
import { collapsedLabel, dayLabel } from '../lib/activity-feed'
import { QUICK_REACTIONS, type ReactionViewer } from '../lib/reactions'
import { ReactionPicker, ReactionPills } from './comment-reactions'
import { useTranslation } from '@/context/i18n-provider'
import { RelativeTime } from '@/features/shared/components/relative-time'
import { AIBadge } from '@/features/shared/components/ai-badge'
import { confirmName } from '@/lib/confirm-name'
import { formatDateTime } from '@/lib/app-locale'
import { initials } from '@/lib/initials'

const TONE: Record<ActivityTone, string> = {
  muted: 'bg-muted text-muted-foreground',
  info: 'bg-info/15 text-info',
  success: 'bg-success/15 text-success',
  warning: 'bg-warning/15 text-warning',
  destructive: 'bg-destructive/15 text-destructive',
}

/**
 * Comment-sized markdown: the renderer's own stylesheet sets 16px text, a page
 * background and document-sized headings. It is unlayered CSS, which beats
 * Tailwind's layered utilities whatever the specificity, hence `!`.
 */
export const COMMENT_MARKDOWN = cn(
  'min-w-0 break-words',
  '[&_.wmde-markdown]:bg-transparent! [&_.wmde-markdown]:text-sm! [&_.wmde-markdown]:leading-relaxed! [&_.wmde-markdown]:text-foreground!',
  '[&_.wmde-markdown_p]:my-1! [&_.wmde-markdown_ul]:my-1! [&_.wmde-markdown_ol]:my-1!',
  '[&_.wmde-markdown_h1]:mt-2! [&_.wmde-markdown_h1]:mb-1! [&_.wmde-markdown_h1]:border-0! [&_.wmde-markdown_h1]:pb-0! [&_.wmde-markdown_h1]:text-section!',
  '[&_.wmde-markdown_h2]:mt-2! [&_.wmde-markdown_h2]:mb-1! [&_.wmde-markdown_h2]:border-0! [&_.wmde-markdown_h2]:pb-0! [&_.wmde-markdown_h2]:text-sm!',
  '[&_.wmde-markdown_h3]:mt-2! [&_.wmde-markdown_h3]:mb-1! [&_.wmde-markdown_h3]:text-sm!',
  '[&_.wmde-markdown_code]:text-xs! [&_.wmde-markdown_pre]:my-2! [&_.wmde-markdown_pre]:max-w-full! [&_.wmde-markdown_pre]:overflow-x-auto! [&_.wmde-markdown_pre]:text-xs!'
)

export function actorInitials(actor: ActivityActor): string {
  if (actor.kind === 'system') return 'SY'
  if (actor.kind === 'ai') return 'AI'
  return initials(actor.name)
}

/**
 * The actor's name. An AI agent renders as the shared AIBadge with its
 * accountable owners; an AI row without provenance reads "AI assistant".
 */
export function ActorName({ actor }: { actor: ActivityActor }) {
  const { t } = useTranslation()
  if (actor.ai) {
    return <AIBadge source="ai_agent" name={actor.ai.name} accountable={actor.ai.accountable} />
  }
  if (actor.kind === 'ai') return <>{t('activity.aiAssistant', 'AI assistant')}</>
  return <>{actor.name}</>
}

/** Relative time ("2 hours ago"), the absolute time on hover. */
export function ActivityTime({ at, className }: { at: string; className?: string }) {
  const d = new Date(at)
  if (Number.isNaN(d.getTime())) return null
  return (
    <RelativeTime
      date={d}
      className={cn('text-xs whitespace-nowrap text-muted-foreground tabular-nums', className)}
    />
  )
}

// ---------------------------------------------------------------------------
// Separators
// ---------------------------------------------------------------------------

export function DaySeparator({ date }: { date: Date }) {
  const { t } = useTranslation()
  const label = dayLabel(date, new Date(), t)
  return (
    <div
      role="separator"
      aria-label={label}
      className="flex items-center gap-3 py-1 text-xs font-medium text-muted-foreground"
    >
      <span aria-hidden className="h-px flex-1 bg-border" />
      <span aria-hidden>{label}</span>
      <span aria-hidden className="h-px flex-1 bg-border" />
    </div>
  )
}

export function UnreadDivider() {
  const { t } = useTranslation()
  const text = t('activity.unread', 'New since your last visit')
  return (
    <div
      role="separator"
      aria-label={text}
      data-activity-unread
      className="flex scroll-mt-4 items-center gap-3 text-xs font-medium text-primary"
    >
      <span aria-hidden className="h-px flex-1 bg-primary/40" />
      <span aria-hidden>{text}</span>
      <span aria-hidden className="h-px flex-1 bg-primary/40" />
    </div>
  )
}

// ---------------------------------------------------------------------------
// System events
// ---------------------------------------------------------------------------

export function EventRow({
  item,
  onLeave,
}: {
  item: ActivityEventItem
  /** Called before the entry opens something else (the panel closes). */
  onLeave?: () => void
}) {
  const Icon = item.icon
  return (
    <div className="flex gap-2.5 px-1" data-activity-event={item.id}>
      <span
        aria-hidden
        className={cn(
          'mt-0.5 flex size-5 shrink-0 items-center justify-center rounded-full',
          TONE[item.tone ?? 'muted']
        )}
      >
        <Icon className="h-3 w-3" />
      </span>
      <div className="min-w-0 flex-1 text-sm">
        <p className="break-words text-muted-foreground">
          {item.actor.name && (
            <span className="font-medium text-foreground">
              <ActorName actor={item.actor} />{' '}
            </span>
          )}
          {item.onOpen ? (
            <button
              type="button"
              className="rounded-sm text-start text-primary hover:underline focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
              onClick={() => {
                onLeave?.()
                item.onOpen?.()
              }}
            >
              {item.summary}
            </button>
          ) : (
            item.summary
          )}{' '}
          <ActivityTime at={item.at} className="ms-2" />
        </p>
        {item.detail && (
          <div className="mt-0.5 text-xs break-words text-muted-foreground">{item.detail}</div>
        )}
      </div>
    </div>
  )
}

export function CollapsedEventsRow({
  items,
  actors,
  onExpand,
}: {
  items: ActivityEventItem[]
  actors: string[]
  onExpand: () => void
}) {
  const { t } = useTranslation()
  const label = collapsedLabel(items.length, actors, t)
  return (
    <button
      type="button"
      onClick={onExpand}
      aria-expanded={false}
      aria-label={t('activity.collapsed.showThem', '{label}. Show them', { label })}
      className="group flex w-full items-center gap-2.5 rounded-md px-1 py-1 text-start text-sm text-muted-foreground hover:bg-accent/60 focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
    >
      <span
        aria-hidden
        className="flex size-5 shrink-0 items-center justify-center rounded-full bg-muted"
      >
        <Layers className="h-3 w-3" />
      </span>
      <span className="min-w-0 flex-1 break-words">
        {label} <ActivityTime at={items[items.length - 1].at} className="ms-2" />
      </span>
      <span className="flex shrink-0 items-center gap-0.5 text-xs font-medium text-foreground group-hover:underline">
        {t('activity.collapsed.show', 'Show')}
        <ChevronDown className="h-3.5 w-3.5" aria-hidden />
      </span>
    </button>
  )
}

// ---------------------------------------------------------------------------
// Comments
// ---------------------------------------------------------------------------

/** Long bodies fold behind "Show more". */
const LONG_BODY = 1200
const MAX_COMMENT_LENGTH = 10_000

export interface CommentCardProps {
  item: ActivityCommentItem
  viewer?: ReactionViewer
  /** Absent: no reactions UI beyond read-only pills. */
  onToggleReaction?: (emoji: string) => void
  popped?: string | null
  /** The viewer's own comment and the API allows it. */
  onEdit?: (body: string) => Promise<void> | void
  onDelete?: () => Promise<void> | void
  /** A failed optimistic send. */
  onRetry?: () => void
  onDiscard?: () => void
  /** Extra classes (a "new" highlight). */
  className?: string
}

/** Wait for the actions menu to close and return the focus before the picker opens. */
const PICKER_AFTER_MENU_MS = 250

export function CommentCard({
  item,
  viewer,
  onToggleReaction,
  popped,
  onEdit,
  onDelete,
  onRetry,
  onDiscard,
  className,
}: CommentCardProps) {
  const { t } = useTranslation()
  const [editing, setEditing] = useState(false)
  const [draft, setDraft] = useState(item.body)
  const [saving, setSaving] = useState(false)
  const [confirmDelete, setConfirmDelete] = useState(false)
  const [expanded, setExpanded] = useState(false)
  const [pickerOpen, setPickerOpen] = useState(false)
  const editRef = useRef<HTMLTextAreaElement>(null)

  useEffect(() => {
    if (editing) editRef.current?.focus()
  }, [editing])

  const reactions = item.reactions ?? []
  const long = item.body.length > LONG_BODY
  const isPending = !!item.pending
  const canReact = !!onToggleReaction && !isPending
  const hasMenu = canReact || !!onEdit || !!onDelete || !isPending

  const menuItems: ActionMenuEntry[] = []
  if (canReact)
    menuItems.push({
      id: 'react',
      label: t('activity.item.addReaction', 'Add reaction'),
      icon: SmilePlus,
      // The picker opens once the menu has closed and handed the focus back
      // to its trigger: opening it sooner closed it again at once.
      onSelect: () => window.setTimeout(() => setPickerOpen(true), PICKER_AFTER_MENU_MS),
    })
  menuItems.push({
    id: 'copy',
    label: t('activity.item.copyText', 'Copy text'),
    icon: Copy,
    onSelect: () => {
      void copyToClipboard(item.body)
      toast.success(t('activity.item.copied', 'Comment copied'))
    },
  })
  if (onEdit && !isPending)
    menuItems.push({
      id: 'edit',
      label: t('activity.item.edit', 'Edit'),
      icon: Pencil,
      onSelect: () => {
        setDraft(item.body)
        setEditing(true)
      },
    })
  if (onDelete && !isPending)
    menuItems.push({
      id: 'delete',
      label: t('activity.item.delete', 'Delete'),
      icon: Trash2,
      destructive: true,
      onSelect: () => setConfirmDelete(true),
    })

  const addReaction = (emoji: string) => {
    if (reactions.find((r) => r.emoji === emoji)?.reactedByMe) return
    onToggleReaction?.(emoji)
  }

  const save = async () => {
    const next = draft.trim()
    if (!next || !onEdit) return
    setSaving(true)
    try {
      await onEdit(next)
      setEditing(false)
    } catch (e) {
      toast.error(getErrorMessage(e, t('activity.item.saveFailed', 'Comment not saved')))
    } finally {
      setSaving(false)
    }
  }

  const remove = async () => {
    if (!onDelete) return
    try {
      await onDelete()
    } catch (e) {
      toast.error(getErrorMessage(e, t('activity.item.deleteFailed', 'Comment not deleted')))
    }
  }

  return (
    <article
      aria-label={t('activity.item.commentBy', 'Comment by {name}', { name: item.actor.name })}
      data-activity-comment={item.id}
      className={cn(
        'group/comment relative rounded-lg border bg-card px-3 pt-2.5 pb-3 shadow-xs',
        item.internal && 'border-warning/40',
        isPending && 'opacity-70',
        item.pending === 'failed' && 'border-destructive/50 opacity-100',
        className
      )}
    >
      <header className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 pe-16">
        <Avatar className="size-6">
          <AvatarFallback className="text-[10px] font-medium">
            {actorInitials(item.actor)}
          </AvatarFallback>
        </Avatar>
        <span className="truncate text-sm font-medium">
          <ActorName actor={item.actor} />
        </span>
        <ActivityTime at={item.at} />
        {item.editedAt && !isPending && (
          <span
            className="text-xs text-muted-foreground"
            title={t('activity.item.editedAt', 'Edited {time}', {
              time: formatDateTime(new Date(item.editedAt)),
            })}
          >
            {`, ${t('activity.item.edited', 'edited')}`}
          </span>
        )}
        {item.visibility === 'client' && (
          <span
            data-testid="comment-visibility-client"
            className="inline-flex shrink-0 items-center gap-1 rounded-full bg-info/15 px-2 py-0.5 text-[11px] font-medium text-info"
            title={t(
              'findings.commentVisibility.clientHint',
              'The campaign client reads this comment.'
            )}
          >
            <Eye className="h-3 w-3" aria-hidden />
            {t('findings.commentVisibility.client', 'Client can see')}
          </span>
        )}
        {item.visibility === 'team' && (
          <span
            data-testid="comment-visibility-team"
            className="inline-flex shrink-0 items-center gap-1 rounded-full bg-muted px-2 py-0.5 text-[11px] font-medium text-muted-foreground"
            title={t(
              'findings.commentVisibility.teamHint',
              'Only the campaign team reads this comment; the client does not.'
            )}
          >
            <Users className="h-3 w-3" aria-hidden />
            {t('findings.commentVisibility.team', 'Team only')}
          </span>
        )}
        {item.fromTracker && (
          <span data-testid="comment-from-tracker" className="inline-flex shrink-0">
            <Tag
              icon={Link2}
              label={t('activity.item.fromTracker', 'From {tracker}', {
                tracker: item.fromTracker.name,
              })}
              title={t(
                'activity.item.fromTrackerHint',
                'Copied from {tracker} {key}. Secrets and e-mail addresses are masked. It cannot be edited here.',
                { tracker: item.fromTracker.name, key: item.fromTracker.issueKey ?? '' }
              )}
            />
          </span>
        )}
        {item.via && (
          <span
            data-testid="comment-via"
            className="inline-flex shrink-0 items-center gap-1 rounded-full bg-muted px-2 py-0.5 text-[11px] font-medium text-muted-foreground"
            title={t(
              'findings.commentVisibility.viaHint',
              'Written by an AI client acting for this person, after they confirmed it.'
            )}
          >
            <Bot className="h-3 w-3" aria-hidden />
            {t('findings.commentVisibility.via', 'via {client}', { client: item.via })}
          </span>
        )}
        {item.internal && (
          <span
            className="inline-flex shrink-0 items-center gap-1 rounded-full bg-warning/15 px-2 py-0.5 text-[11px] font-medium text-warning"
            title={t(
              'activity.item.internalTitle',
              'Internal: only people in your organization see it. Never sent to Jira or other integrations.'
            )}
          >
            <Lock className="h-3 w-3" aria-hidden />
            {t('activity.item.internal', 'Internal')}
          </span>
        )}
      </header>

      {/* Hover / focus action bar. Touch screens (no hover) keep only "⋯". */}
      {!editing && hasMenu && (
        <div
          className={cn(
            'absolute -top-3 end-2 flex items-center gap-0.5 rounded-md border bg-popover p-0.5 shadow-sm transition-opacity',
            'opacity-0 group-focus-within/comment:opacity-100 group-hover/comment:opacity-100',
            pickerOpen && 'opacity-100',
            '[@media(hover:none)]:opacity-100'
          )}
        >
          {canReact &&
            QUICK_REACTIONS.map((e) => {
              const mine = reactions.find((r) => r.emoji === e)?.reactedByMe
              return (
                <button
                  key={e}
                  type="button"
                  aria-label={
                    mine
                      ? t('activity.item.removeReaction', 'Remove your {emoji} reaction', {
                          emoji: e,
                        })
                      : t('activity.item.reactWith', 'React with {emoji}', { emoji: e })
                  }
                  aria-pressed={!!mine}
                  onClick={() => onToggleReaction?.(e)}
                  className={cn(
                    'flex size-7 items-center justify-center rounded text-sm hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none [@media(hover:none)]:hidden',
                    mine && 'bg-primary/10'
                  )}
                >
                  {e}
                </button>
              )
            })}
          {canReact && (
            <ReactionPicker
              onSelect={addReaction}
              viewerId={viewer?.id}
              open={pickerOpen}
              onOpenChange={setPickerOpen}
            >
              <button
                type="button"
                aria-label={t('activity.item.addReaction', 'Add reaction')}
                title={t('activity.item.addReaction', 'Add reaction')}
                className="flex size-7 items-center justify-center rounded text-muted-foreground hover:bg-accent hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none [@media(hover:none)]:sr-only"
              >
                <SmilePlus className="h-4 w-4" aria-hidden />
              </button>
            </ReactionPicker>
          )}
          <ActionMenu
            title={t('activity.item.actions', 'Comment actions')}
            label={t('activity.item.actions', 'Comment actions')}
            items={menuItems}
            trigger={
              <button
                type="button"
                aria-label={t('activity.item.actions', 'Comment actions')}
                className="flex size-7 items-center justify-center rounded text-muted-foreground hover:bg-accent hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
              >
                <MoreHorizontal className="h-4 w-4" aria-hidden />
              </button>
            }
          />
        </div>
      )}

      {editing ? (
        <div className="mt-2 space-y-2">
          <Textarea
            ref={editRef}
            aria-label={t('activity.item.editLabel', 'Edit comment')}
            value={draft}
            maxLength={MAX_COMMENT_LENGTH}
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => {
              if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                e.preventDefault()
                void save()
              }
              if (e.key === 'Escape') {
                // Cancel the edit, not the whole panel.
                e.preventDefault()
                e.stopPropagation()
                setEditing(false)
              }
            }}
            className="max-h-60 min-h-20 resize-y text-sm"
          />
          <div className="flex justify-end gap-2">
            <Button variant="ghost" size="sm" onClick={() => setEditing(false)}>
              {t('activity.item.cancel', 'Cancel')}
            </Button>
            <Button size="sm" onClick={() => void save()} disabled={!draft.trim() || saving}>
              {t('activity.item.save', 'Save')}
            </Button>
          </div>
        </div>
      ) : (
        <div className="relative mt-1.5 min-w-0 ps-8">
          <div className={cn(long && !expanded && 'max-h-64 overflow-hidden')}>
            <MarkdownPreview content={item.body} className={COMMENT_MARKDOWN} />
          </div>
          {long && (
            <button
              type="button"
              onClick={() => setExpanded((v) => !v)}
              className="mt-1 text-xs font-medium text-primary hover:underline"
            >
              {expanded
                ? t('activity.item.showLess', 'Show less')
                : t('activity.item.showMore', 'Show more')}
            </button>
          )}
          {item.truncated && (
            <p className="mt-1 text-xs text-muted-foreground italic">
              {t('activity.item.truncated', 'Preview; the comment is longer.')}
            </p>
          )}
        </div>
      )}

      {item.attachments && item.attachments.length > 0 && (
        <ul
          className="mt-2 flex flex-wrap gap-1.5 ps-8"
          aria-label={t('activity.item.attachments', 'Attachments')}
        >
          {item.attachments.map((a) => (
            <li key={a.id}>
              {/* The URL is data: SafeExternalLink (safeHref) or plain text. */}
              <SafeExternalLink
                href={a.url}
                className="inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs hover:bg-accent"
              >
                <Paperclip className="h-3 w-3" aria-hidden />
                <span className="max-w-48 truncate">{a.filename}</span>
              </SafeExternalLink>
            </li>
          ))}
        </ul>
      )}

      {reactions.length > 0 && (
        <ReactionPills
          className="mt-2 ps-8"
          reactions={reactions}
          viewer={viewer}
          onToggle={canReact ? onToggleReaction : undefined}
          onAdd={canReact ? addReaction : undefined}
          popped={popped}
        />
      )}

      {item.pending === 'sending' && (
        <p className="mt-2 ps-8 text-xs text-muted-foreground" role="status">
          {t('activity.item.sending', 'Sending…')}
        </p>
      )}
      {item.pending === 'failed' && (
        <div className="mt-2 flex flex-wrap items-center gap-2 ps-8 text-xs" role="alert">
          <span className="text-destructive">{t('activity.item.notSent', 'Not sent.')}</span>
          {onRetry && (
            <Button variant="outline" size="sm" className="h-7" onClick={onRetry}>
              <RotateCcw className="h-3.5 w-3.5" />
              {t('activity.item.retry', 'Retry')}
            </Button>
          )}
          {onDiscard && (
            <Button variant="ghost" size="sm" className="h-7" onClick={onDiscard}>
              <X className="h-3.5 w-3.5" />
              {t('activity.item.discard', 'Discard')}
            </Button>
          )}
        </div>
      )}

      {onDelete && (
        <ConfirmDialog
          open={confirmDelete}
          onOpenChange={setConfirmDelete}
          title={t('confirm.comment.deleteTitle', 'Delete this comment?')}
          desc={t(
            'confirm.comment.deleteDesc',
            'The comment is permanently removed for everyone who can see this thread. The finding itself is not changed.'
          )}
          typeToConfirm={confirmName(item.body, item.id)}
          confirmText={t('confirm.comment.deleteButton', 'Delete comment')}
          destructive
          handleConfirm={() => {
            setConfirmDelete(false)
            void remove()
          }}
        />
      )}
    </article>
  )
}
