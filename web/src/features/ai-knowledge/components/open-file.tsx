'use client'

/** One open file: what it shows depends on its state and on what the person may do. */

import { useState, type ReactNode } from 'react'
import { Check, Ellipsis, History, X } from 'lucide-react'
import { createPortal } from 'react-dom'
import { toast } from 'sonner'

import type { CopyOwner } from '@/components/document-workspace/lib/unsaved-copy'
import type { EditorMode } from '@/components/document-workspace/document-editor'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { ActionMenu, type ActionMenuEntry } from '@/components/ui/action-menu'
import { Button } from '@/components/ui/button'
import { IconButton } from '@/components/ui/icon-button'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { EmptyState } from '@/features/shared'
import { ReasonConfirmDialog } from '@/features/shared/components/reason-confirm-dialog'
import { ApiClientError, getErrorMessage } from '@/lib/api/error-handler'
import { formatDateTime } from '@/lib/app-locale'
import { toDisplayText } from '@/lib/untrusted-text'

import {
  KNOWLEDGE_ERROR,
  knowledge,
  useKnowledgeFile,
  useKnowledgeRefresh,
  useKnowledgeVersion,
  type KnowledgeFileDetail,
  type KnowledgeSource,
  type KnowledgeVersion,
} from '../api/use-ai-knowledge'
import type { TemplateId } from '../lib/templates'
import { EditFile, type EditHandle, type Session } from './edit-file'
import { FileFacts } from './file-facts'
import { HistoryView, VersionText, personName } from './history-view'
import { MoveDialog } from './move-dialog'
import { NoticeBand } from './notice-band'

export interface OpenDoc {
  /** Stays the same when a new file gets its id. */
  key: string
  fileId: string | null
  folderId: string
  template?: TemplateId
  /** Begin with the text this browser kept. */
  putBack?: boolean
}

export interface OpenFileProps {
  doc: OpenDoc
  active: boolean
  folders: readonly KnowledgeSource[]
  maxBytes: number
  canManage: boolean
  owner: CopyOwner
  mode: EditorMode
  onMode: (mode: EditorMode) => void
  /** Where the page header takes this file's buttons. */
  actionsSlot: HTMLElement | null
  onHandle: (key: string, handle: EditHandle | null) => void
  onUnsaved: (key: string, unsaved: 'no' | 'yes' | 'bar') => void
  onTitle: (key: string, title: string) => void
  onCreated: (key: string, fileId: string) => void
  onFolder: (key: string, folderId: string) => void
  onGone: (key: string) => void
}

let sessions = 0
const lines = (text: string) => text.replace(/\r\n?/g, '\n')

/** The text to go on from when there is no draft. */
const baseOf = (f?: KnowledgeFileDetail): KnowledgeVersion | undefined =>
  f?.waiting ?? f?.rejected ?? f?.in_use

export function OpenFile(props: OpenFileProps) {
  const { doc, active, folders, canManage, actionsSlot, onGone } = props
  const { t } = useTranslation()
  const refresh = useKnowledgeRefresh()
  const { data: file, error } = useKnowledgeFile(doc.fileId)
  const [session, setSession] = useState<Session | null>(() =>
    doc.fileId ? null : { n: ++sessions, revision: 0, title: '', text: '', autoName: true }
  )
  const [editing, setEditing] = useState(false)
  const [changed, setChanged] = useState(false)
  const [history, setHistory] = useState(false)
  const [ask, setAsk] = useState<'move' | 'delete' | 'replace' | null>(null)
  const [restoring, setRestoring] = useState<KnowledgeVersion | null>(null)
  const [handle, setHandle] = useState<EditHandle | null>(null)

  const draft = file?.draft && !file.draft.hidden ? file.draft : undefined
  const base = draft ? undefined : baseOf(file)
  const screen: 'reader' | 'review' | 'closed' | 'edit' = !canManage
    ? 'reader'
    : file?.can_approve && file.waiting && !draft && !editing && !session
      ? 'review'
      : file?.draft?.hidden
        ? 'closed'
        : 'edit'
  const { data: baseText } = useKnowledgeVersion(
    screen === 'edit' && !session ? doc.fileId : null,
    base?.id
  )
  if (screen === 'edit' && !session && file) {
    if (draft)
      setSession({
        n: ++sessions,
        revision: draft.revision ?? 0,
        savedAt: draft.updated_at,
        title: draft.title ?? file.title,
        text: lines(draft.text ?? ''),
        autoName: false,
      })
    else if (baseText)
      setSession({
        n: ++sessions,
        revision: 0,
        title: baseText.title,
        text: lines(baseText.text),
        autoName: false,
      })
  }

  const startAgain = async () => {
    if (doc.fileId) await refresh(doc.fileId)
    setHistory(false)
    setEditing(false)
    setSession(null)
  }
  const inHeader = (buttons: ReactNode) =>
    active && actionsSlot ? createPortal(buttons, actionsSlot) : null
  // The history has its own buttons, and only one set is up there at a time.
  const bodyHeader = (buttons: ReactNode) => (history ? null : inHeader(buttons))

  const restore = async (v: KnowledgeVersion) => {
    try {
      if (handle && !(await handle.flush())) return
      await knowledge.restore(doc.fileId ?? '', v.id, handle?.revision() ?? 0)
      toast.success(t('settings.ai.knowledge.history.restored', 'Restored as a draft'))
      await startAgain()
    } catch (err) {
      toast.error(getErrorMessage(err))
    }
  }

  const menuItems = (extra: ActionMenuEntry[] = []): ActionMenuEntry[] => [
    ...extra,
    {
      id: 'move',
      label: t('settings.ai.knowledge.menu.move', 'Move to folder'),
      onSelect: () => setAsk('move'),
    },
    {
      id: 'delete',
      label: t('settings.ai.knowledge.menu.delete', 'Delete file'),
      destructive: true,
      onSelect: () => setAsk('delete'),
    },
  ]
  const menu = (items: ActionMenuEntry[]) => (
    <ActionMenu
      keepMenu
      items={items}
      title={toDisplayText(file?.title ?? t('settings.ai.knowledge.newFile', 'New file'))}
      label={t('settings.ai.knowledge.menu.label', 'File actions')}
      trigger={
        <IconButton variant="outline" label={t('settings.ai.knowledge.menu.label', 'File actions')}>
          <Ellipsis aria-hidden />
        </IconButton>
      }
    />
  )
  const historyButton = (
    <Button variant="outline" className="max-md:hidden" onClick={() => setHistory(true)}>
      <History aria-hidden />
      {t('settings.ai.knowledge.history.open', 'History')}
    </Button>
  )
  const historyItem: ActionMenuEntry = {
    id: 'history',
    label: t('settings.ai.knowledge.history.open', 'History'),
    onSelect: () => setHistory(true),
  }

  let body: ReactNode
  if (doc.fileId && error && !file) {
    body = (
      <EmptyState
        card={false}
        title={t('settings.ai.knowledge.gone', 'This file is not here')}
        description={t('settings.ai.knowledge.goneHint', 'It was deleted, or you may not open it.')}
        action={
          <Button variant="outline" onClick={() => onGone(doc.key)}>
            {t('settings.ai.knowledge.history.close', 'Close')}
          </Button>
        }
      />
    )
  } else if (screen !== 'edit' && file) {
    const shown = screen === 'review' ? file.waiting : (file.in_use ?? file.waiting)
    const closed = file.draft?.hidden && (
      <NoticeBand
        tone="plain"
        title={t('settings.ai.knowledge.closed.title', '{name} is working on a draft', {
          name: file.draft.updated_by?.name
            ? toDisplayText(file.draft.updated_by.name)
            : t('settings.ai.knowledge.somebody', 'Somebody'),
        })}
      >
        {t(
          'settings.ai.knowledge.closed.hint',
          'Since {time}; ask them or a member of the folder’s teams.',
          {
            time: formatDateTime(file.draft.updated_at),
          }
        )}
      </NoticeBand>
    )
    body =
      screen === 'review' && file.waiting ? (
        <ReviewFile
          key={file.waiting.id}
          file={file}
          waiting={file.waiting}
          closed={closed}
          changed={changed}
          onChanged={setChanged}
          inHeader={bodyHeader}
          before={historyButton}
          after={menu(
            menuItems([
              historyItem,
              ...(file.draft?.hidden
                ? []
                : [
                    {
                      id: 'edit',
                      label: t('settings.ai.knowledge.menu.edit', 'Edit this text'),
                      onSelect: () => setEditing(true),
                    },
                  ]),
            ])
          )}
          onDecided={startAgain}
        />
      ) : (
        <>
          {closed}
          {screen === 'closed' && bodyHeader(historyButton)}
          {shown ? (
            <VersionText fileId={file.id} version={shown} />
          ) : (
            <p className="p-6 text-body text-muted-foreground">
              {t('settings.ai.knowledge.closed.nothing', 'Nothing of this file can be read yet.')}
            </p>
          )}
        </>
      )
  } else if (session) {
    body = (
      <EditFile
        {...props}
        key={session.n}
        session={session}
        file={file}
        onHandle={(key, h) => {
          setHandle(h)
          props.onHandle(key, h)
        }}
        hidden={history}
        inHeader={inHeader}
        before={file ? historyButton : null}
        menu={(items) => menu(file ? menuItems([historyItem, ...items]) : items)}
        onStartAgain={startAgain}
      />
    )
  } else {
    body = (
      <div className="grid gap-2 p-4" aria-busy>
        <Skeleton className="h-4 w-2/3" />
        <Skeleton className="h-4 w-1/2" />
      </div>
    )
  }

  return (
    <div
      role="tabpanel"
      id={`panel-${doc.key}`}
      aria-labelledby={`tab-${doc.key}`}
      hidden={!active}
      className={active ? 'flex min-h-0 min-w-0 flex-1 flex-col' : undefined}
    >
      {history && file && (
        <HistoryView
          file={file}
          draftText={handle && (draft || handle.revision() > 0) ? handle.text() : null}
          onRestore={
            canManage && !file.draft?.hidden
              ? async (v) => {
                  if (handle && (handle.revision() > 0 || draft)) {
                    setRestoring(v)
                    setAsk('replace')
                  } else await restore(v)
                }
              : undefined
          }
          onClose={() => setHistory(false)}
          actions={inHeader}
        />
      )}
      <div
        hidden={history}
        className={history ? undefined : 'flex min-h-0 min-w-0 flex-1 flex-col'}
      >
        {body}
      </div>
      {file && (screen === 'review' || screen === 'reader' || screen === 'closed') && !history && (
        <FileFacts file={file} folder={folders.find((f) => f.id === file.source_id)} />
      )}
      {ask === 'move' && file && (
        <MoveDialog
          file={file}
          folders={folders}
          beforeMove={handle ? handle.flush : undefined}
          onClose={() => setAsk(null)}
          onMoved={() => void startAgain()}
        />
      )}
      <ConfirmDialog
        open={ask === 'delete'}
        onOpenChange={(o) => !o && setAsk(null)}
        destructive
        title={t('settings.ai.knowledge.delete.title', 'Delete this file?')}
        desc={toDisplayText(file?.title ?? '')}
        confirmText={t('settings.ai.knowledge.delete.action', 'Delete file')}
        consequences={[
          t('settings.ai.knowledge.delete.versions', 'Every version and the draft go'),
          ...(file?.in_use
            ? [t('settings.ai.knowledge.delete.stops', 'AI stops reading it at once')]
            : []),
        ]}
        audited
        handleConfirm={async () => {
          try {
            handle?.forget()
            await knowledge.deleteFile(doc.fileId ?? '')
            toast.success(t('settings.ai.knowledge.delete.done', 'File deleted'))
            setAsk(null)
            onGone(doc.key)
            await refresh()
          } catch (err) {
            toast.error(getErrorMessage(err))
          }
        }}
      />
      <ConfirmDialog
        open={ask === 'replace' && restoring !== null}
        onOpenChange={(o) => !o && setAsk(null)}
        destructive
        title={t('settings.ai.knowledge.history.replaceTitle', 'Replace the draft?')}
        desc={t(
          'settings.ai.knowledge.history.replaceDesc',
          'Version {version} takes its place, and the draft’s text is lost.',
          { version: restoring?.version ?? 0 }
        )}
        confirmText={t('settings.ai.knowledge.history.replace', 'Replace draft')}
        handleConfirm={async () => {
          if (restoring) await restore(restoring)
          setAsk(null)
        }}
      />
    </div>
  )
}

/** A waiting text, read by somebody who may approve it. */
function ReviewFile({
  file,
  waiting,
  closed,
  changed,
  onChanged,
  inHeader,
  before,
  after,
  onDecided,
}: {
  file: KnowledgeFileDetail
  waiting: KnowledgeVersion
  closed: ReactNode
  /** The text was replaced while this person read it. */
  changed: boolean
  onChanged: (changed: boolean) => void
  inHeader: (buttons: ReactNode) => ReactNode
  before: ReactNode
  after: ReactNode
  onDecided: () => Promise<void>
}) {
  const { t } = useTranslation()
  const refresh = useKnowledgeRefresh()
  const { data } = useKnowledgeVersion(file.id, waiting.id)
  const [busy, setBusy] = useState(false)
  const [rejecting, setRejecting] = useState(false)
  const [heldBack, setHeldBack] = useState(false)

  const approve = async (acknowledge: boolean) => {
    if (!data) return
    setBusy(true)
    try {
      await knowledge.approve(file.id, waiting.id, data.digest, acknowledge)
      onChanged(false)
      toast.success(t('settings.ai.knowledge.review.approved', 'Approved'))
      await onDecided()
    } catch (err) {
      const code = err instanceof ApiClientError ? err.code : ''
      if (code === KNOWLEDGE_ERROR.quarantine) setHeldBack(true)
      else if (code === KNOWLEDGE_ERROR.textChanged) {
        onChanged(true)
        await refresh(file.id)
      } else toast.error(getErrorMessage(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      {inHeader(
        <>
          {before}
          <Button variant="outline" disabled={busy} onClick={() => setRejecting(true)}>
            <X aria-hidden />
            {t('settings.ai.knowledge.review.reject', 'Reject')}
          </Button>
          <Button disabled={busy || !data} onClick={() => void approve(false)}>
            <Check aria-hidden />
            {t('settings.ai.knowledge.review.approve', 'Approve')}
          </Button>
          {after}
        </>
      )}
      {closed}
      {changed && (
        <NoticeBand
          title={t(
            'settings.ai.knowledge.review.changed',
            'The text changed while you were reading'
          )}
        >
          {t('settings.ai.knowledge.review.changedHint', 'Read the new text below, then decide.')}
        </NoticeBand>
      )}
      <NoticeBand
        tone={waiting.quarantined ? 'warning' : 'plain'}
        title={
          waiting.quarantined
            ? t('settings.ai.knowledge.review.heldBack', 'Held back: it reads like orders to an AI')
            : t('settings.ai.knowledge.review.title', 'Version {version} waits for approval', {
                version: waiting.version,
              })
        }
      >
        {t('settings.ai.knowledge.review.sentBy', '{name}, {time}', {
          name: personName(t, waiting),
          time: formatDateTime(waiting.created_at),
        })}
      </NoticeBand>
      <VersionText fileId={file.id} version={waiting} />
      <div className="border-t px-4 py-2">
        <p className="text-dense text-muted-foreground">
          {t(
            'settings.ai.knowledge.review.exact',
            'Approving approves exactly the text, file name and folder shown here.'
          )}
        </p>
      </div>
      <ReasonConfirmDialog
        open={rejecting}
        onOpenChange={setRejecting}
        title={t('settings.ai.knowledge.review.rejectTitle', 'Reject this text?')}
        description={t(
          'settings.ai.knowledge.review.rejectDesc',
          'The writer sees the reason beside the text, and a version in use stays in use.'
        )}
        reasonLabel={t('settings.ai.knowledge.review.reason', 'What should change')}
        maxLength={500}
        submitLabel={t('settings.ai.knowledge.review.reject', 'Reject')}
        errorMessage={(err) => getErrorMessage(err)}
        onSubmit={async (reason) => {
          await knowledge.reject(file.id, waiting.id, reason)
          setRejecting(false)
          toast.success(t('settings.ai.knowledge.review.rejected', 'Rejected'))
          await onDecided()
        }}
      />
      <ConfirmDialog
        open={heldBack}
        onOpenChange={setHeldBack}
        title={t('settings.ai.knowledge.review.heldTitle', 'Approve it anyway?')}
        desc={t(
          'settings.ai.knowledge.review.heldDesc',
          'Some of this text reads like instructions to an AI, so approve only plain facts.'
        )}
        confirmText={t('settings.ai.knowledge.review.approve', 'Approve')}
        audited
        handleConfirm={async () => {
          await approve(true)
          setHeldBack(false)
        }}
      />
    </>
  )
}
