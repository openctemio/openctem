'use client'

/** Writing one file: the draft is saved while typing, and says so. */

import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { MessageCircleQuestion, Send } from 'lucide-react'
import { toast } from 'sonner'

import type { CodeEditorHandle } from '@/components/document-workspace/code-editor'
import { DocumentEditor } from '@/components/document-workspace/document-editor'
import {
  createDraftSaver,
  type DraftSaver,
  type SaverState,
} from '@/components/document-workspace/lib/draft-saver'
import { fileNameFrom } from '@/components/document-workspace/lib/outline'
import {
  dropCopy,
  keepCopy,
  readCopy,
  type StoredCopy,
} from '@/components/document-workspace/lib/unsaved-copy'
import { useCalm } from '@/components/document-workspace/lib/use-calm'
import { TextCompare, useComparison } from '@/components/document-workspace/text-compare'
import { ConfirmDialog } from '@/components/confirm-dialog'
import type { ActionMenuEntry } from '@/components/ui/action-menu'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { useTranslation } from '@/context/i18n-provider'
import { SettingsSaveBar } from '@/features/shared/components/settings-save-bar'
import { getErrorMessage } from '@/lib/api/error-handler'
import { formatDateTime, formatTime } from '@/lib/app-locale'
import { formatBytes } from '@/lib/format-metric'
import { toDisplayText } from '@/lib/untrusted-text'

import {
  knowledge,
  useKnowledgeFile,
  useKnowledgeRefresh,
  type KnowledgeFileDetail,
} from '../api/use-ai-knowledge'
import { takesFiles } from '../lib/file-state'
import { saveDraft } from '../lib/save-draft'
import { templateText } from '../lib/templates'
import { AskSheet } from './ask-sheet'
import { FileFacts } from './file-facts'
import { RenameDialog } from './folder-dialog'
import { NoticeBand } from './notice-band'
import type { OpenFileProps } from './open-file'
import { TemplateList } from './start-panel'

/** What an editor starts from; another `n` starts it again. */
export interface Session {
  n: number
  /** Revision of the draft the text is (0: no draft). */
  revision: number
  title: string
  text: string
  /** When the draft was saved last. */
  savedAt?: string
  /** The name follows the first heading. */
  autoName: boolean
}

export interface EditHandle {
  flush: () => Promise<boolean>
  /** The text is given up: nothing is saved or kept. */
  forget: () => void
  revision: () => number
  text: () => string
}

const bytesOf = (text: string) => new TextEncoder().encode(text).length

export function EditFile({
  doc,
  active,
  folders,
  maxBytes,
  owner,
  mode,
  onMode,
  onHandle,
  onUnsaved,
  onTitle,
  onCreated,
  onFolder,
  onGone,
  session,
  file,
  hidden,
  inHeader,
  before,
  menu,
  onStartAgain,
}: OpenFileProps & {
  session: Session
  file?: KnowledgeFileDetail
  /** The history covers it. */
  hidden: boolean
  inHeader: (buttons: ReactNode) => ReactNode
  before: ReactNode
  menu: (items: ActionMenuEntry[]) => ReactNode
  onStartAgain: () => Promise<void>
}) {
  const { t, locale } = useTranslation()
  const refresh = useKnowledgeRefresh()
  const editor = useRef<CodeEditorHandle | null>(null)
  const saver = useRef<DraftSaver | null>(null)
  const untitled = t('settings.ai.knowledge.untitled', 'untitled')

  const [first] = useState(() => session.title || fileNameFrom('', untitled))
  // The latest of what the saver sends; it runs outside of rendering.
  const now = useRef({
    fileId: doc.fileId,
    folderId: doc.folderId,
    text: session.text,
    title: first,
    autoName: session.autoName,
    given: false,
  })
  const [state, setState] = useState<SaverState>({
    phase: 'clean',
    revision: session.revision,
    unsaved: false,
    copy: 'none',
  })
  const latest = useRef(state)
  const [title, setTitle] = useState(first)
  const [empty, setEmpty] = useState(session.text === '')
  const [kb, setKb] = useState(() => bytesOf(session.text))
  const [copy, setCopy] = useState<StoredCopy | null>(null)
  const [dialog, setDialog] = useState<'rename' | 'ask' | 'discard' | null>(null)
  /** My text while it stands beside the saved one. */
  const [comparing, setComparing] = useState<string | null>(null)
  const [sending, setSending] = useState(false)

  const calls = useRef({ onUnsaved, onTitle, onCreated, onHandle, refresh })
  useEffect(() => {
    calls.current = { onUnsaved, onTitle, onCreated, onHandle, refresh }
  })
  useEffect(() => {
    now.current.folderId = doc.folderId
  }, [doc.folderId])

  const [target] = useState({ key: doc.key, owner, session, putBack: doc.putBack })
  useEffect(() => {
    const { key, owner: who, session: from, putBack } = target
    const me = now.current
    const copyId = () => me.fileId ?? key
    const s = createDraftSaver({
      revision: from.revision,
      async save(d) {
        const made = me.fileId === null
        const got = await saveDraft({
          fileId: me.fileId,
          sourceId: me.folderId,
          revision: d.revision,
          title: d.title,
          text: d.text,
          autoName: me.autoName,
        })
        if (made) {
          me.fileId = got.file_id
          dropCopy(who, key)
          calls.current.onCreated(key, got.file_id)
        }
        // The list shows the new state; the text on the screen stays.
        if (made || d.revision === 0 || got.title !== from.title)
          void calls.current.refresh(got.file_id)
        return { revision: got.revision, secretLine: got.secret_line }
      },
      keepCopy: (d) => !me.given && keepCopy(who, copyId(), d),
      dropCopy: () => dropCopy(who, copyId()),
      onState(next) {
        latest.current = next
        setState(next)
        const bar = next.phase === 'offline' || next.phase === 'refused'
        calls.current.onUnsaved(key, next.unsaved ? (bar ? 'bar' : 'yes') : 'no')
      },
    })
    s.start({ title: me.title, text: from.text })
    saver.current = s
    calls.current.onTitle(key, me.title)
    calls.current.onHandle(key, {
      flush: () => s.flush(),
      forget() {
        me.given = true
        s.start({ title: me.title, text: me.text })
        dropCopy(who, copyId())
      },
      revision: () => latest.current.revision,
      text: () => me.text,
    })
    const kept = readCopy(who, copyId())
    if (kept && !putBack && kept.text !== from.text) setCopy(kept)
    return () => {
      if (!me.given) void s.flush()
      s.stop()
      calls.current.onUnsaved(key, 'no')
      calls.current.onHandle(key, null)
    }
  }, [target])

  const count = useCalm((text) => setKb(bytesOf(text)), doc.key)
  const change = useCallback(
    (text: string) => {
      const me = now.current
      me.text = text
      if (me.autoName) {
        me.title = fileNameFrom(text, untitled)
        setTitle(me.title)
        calls.current.onTitle(doc.key, me.title)
      }
      setEmpty(text === '')
      count(text)
      saver.current?.edit(me.title, text)
    },
    [count, doc.key, untitled]
  )

  // What the text starts with: the editor comes later than the page.
  const [start] = useState({ template: doc.template, putBack: doc.putBack })
  /** A text chosen before the editor was there. */
  const wanted = useRef<string | null>(null)
  const putText = (text: string) => {
    if (editor.current) editor.current.replaceAll(text)
    else wanted.current = text
  }
  const setEditor = useCallback(
    (h: CodeEditorHandle | null) => {
      const first = h && !editor.current
      editor.current = h
      if (!first) return
      if (wanted.current !== null) {
        h.replaceAll(wanted.current)
        wanted.current = null
        return
      }
      if (now.current.text !== '') return
      const kept = start.putBack ? readCopy(owner, doc.key) : null
      if (kept) h.replaceAll(kept.text)
      else if (start.template) h.replaceAll(templateText(start.template, locale))
    },
    [doc.key, locale, owner, start]
  )

  const rename = async (name: string) => {
    const me = now.current
    const old = { title: me.title, autoName: me.autoName }
    Object.assign(me, { title: name, autoName: false })
    saver.current?.edit(name, me.text)
    const done = await saver.current?.flush()
    if (!done && latest.current.phase === 'refused') {
      const reason = latest.current.reason
      Object.assign(me, old)
      saver.current?.edit(old.title, me.text)
      throw new Error(reason)
    }
    setTitle(name)
    calls.current.onTitle(doc.key, name)
  }

  const send = async () => {
    setSending(true)
    try {
      if (!(await saver.current?.flush())) return
      const { secretLine, revision } = latest.current
      if (secretLine) {
        editor.current?.goToLine(secretLine)
        return
      }
      await knowledge.send(now.current.fileId ?? '', revision)
      toast.success(t('settings.ai.knowledge.sent', 'Sent for approval'))
      await onStartAgain()
    } catch (err) {
      toast.error(getErrorMessage(err))
    } finally {
      setSending(false)
    }
  }

  const discard = async () => {
    try {
      const id = now.current.fileId
      now.current.given = true
      dropCopy(owner, id ?? doc.key)
      if (id && latest.current.revision > 0)
        await knowledge.discardDraft(id, latest.current.revision)
      setDialog(null)
      if (!id || !file || file.versions.length === 0) {
        onGone(doc.key)
        await refresh()
      } else await onStartAgain()
    } catch (err) {
      now.current.given = false
      toast.error(getErrorMessage(err))
    }
  }

  const hasDraft = state.revision > 0 || state.unsaved
  const canSend = hasDraft && !empty
  const folder = folders.find((f) => f.id === (file?.source_id ?? doc.folderId))
  const bar = state.phase === 'offline' || state.phase === 'refused'
  const notSaved =
    state.phase === 'refused'
      ? t('settings.ai.knowledge.save.refused', 'Not saved.')
      : state.copy === 'kept'
        ? t('settings.ai.knowledge.save.kept', 'Not saved. Kept in this browser.')
        : t('settings.ai.knowledge.save.screen', 'Not saved. The text is only on this screen.')

  const savedAt = state.savedAt ?? (state.revision > 0 ? session.savedAt : undefined)
  const saved =
    state.phase === 'waiting' || state.phase === 'saving'
      ? t('settings.ai.knowledge.save.saving', 'Saving…')
      : state.phase === 'conflict'
        ? notSaved
        : savedAt
          ? t('settings.ai.knowledge.save.savedAt', 'Draft saved {time}', {
              time:
                new Date(savedAt).toDateString() === new Date().toDateString()
                  ? formatTime(savedAt)
                  : formatDateTime(savedAt),
            })
          : state.revision > 0
            ? t('settings.ai.knowledge.save.saved', 'Draft saved')
            : doc.fileId
              ? null
              : t('settings.ai.knowledge.save.start', 'Saved when you start writing')

  const targets = folders.filter(takesFiles)
  const banner = (
    <>
      {state.phase === 'conflict' && state.conflict && (
        <NoticeBand
          title={t('settings.ai.knowledge.conflict.title', '{name} saved this file at {time}', {
            name: state.conflict.by
              ? toDisplayText(state.conflict.by)
              : t('settings.ai.knowledge.somebody', 'Somebody'),
            time: state.conflict.at ? formatDateTime(state.conflict.at) : '',
          })}
          actions={
            <>
              <Button
                variant="outline"
                size="sm"
                onClick={() => setComparing((c) => (c === null ? now.current.text : null))}
              >
                {comparing !== null
                  ? t('settings.ai.knowledge.history.closeCompare', 'Close compare')
                  : t('settings.ai.knowledge.history.compare', 'Compare')}
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  setComparing(null)
                  void saver.current?.keepMine(state.conflict?.revision ?? 0)
                }}
              >
                {t('settings.ai.knowledge.conflict.mine', 'Keep mine')}
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  now.current.given = true
                  dropCopy(owner, now.current.fileId ?? doc.key)
                  void onStartAgain()
                }}
              >
                {t('settings.ai.knowledge.conflict.theirs', 'Use theirs')}
              </Button>
            </>
          }
        >
          {t(
            'settings.ai.knowledge.conflict.hint',
            'Your text is not saved until you choose which one stays.'
          )}
        </NoticeBand>
      )}
      {copy && (
        <NoticeBand
          title={t('settings.ai.knowledge.copy.title', 'Text from {time} was not saved', {
            time: formatDateTime(copy.at),
          })}
          actions={
            <>
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  setCopy(null)
                  putText(copy.text)
                }}
              >
                {t('settings.ai.knowledge.copy.back', 'Put it back')}
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  setCopy(null)
                  dropCopy(owner, now.current.fileId ?? doc.key)
                }}
              >
                {t('settings.ai.knowledge.copy.drop', 'Delete it')}
              </Button>
            </>
          }
        >
          {t(
            'settings.ai.knowledge.copy.hint',
            'It was kept in this browser, and Undo brings back the current text.'
          )}
        </NoticeBand>
      )}
      {file?.rejected && !file.waiting && (
        <NoticeBand
          title={t(
            'settings.ai.knowledge.rejectedBy',
            '{name} rejected version {version}, {time}',
            {
              name: file.rejected.decider?.name
                ? toDisplayText(file.rejected.decider.name)
                : t('settings.ai.knowledge.somebody', 'Somebody'),
              version: file.rejected.version,
              time: formatDateTime(file.rejected.decided_at),
            }
          )}
        >
          {toDisplayText(file.rejected.rejected_reason)}
        </NoticeBand>
      )}
      {file?.waiting && (
        <NoticeBand
          tone="plain"
          title={t('settings.ai.knowledge.waits', 'Version {version} waits for approval', {
            version: file.waiting.version,
          })}
        >
          {t(
            'settings.ai.knowledge.waitsHint',
            'Changing the text makes a new version, sent again.'
          )}
        </NoticeBand>
      )}
      {state.secretLine !== undefined && state.secretLine > 0 && (
        <NoticeBand
          tone="danger"
          title={t('settings.ai.knowledge.secret', 'Line {line} seems to hold a password or key', {
            line: state.secretLine,
          })}
          actions={
            <Button
              variant="outline"
              size="sm"
              onClick={() => editor.current?.goToLine(state.secretLine ?? 1)}
            >
              {t('settings.ai.knowledge.secretGo', 'Go to line')}
            </Button>
          }
        >
          {t('settings.ai.knowledge.secretHint', 'Take it out before you send the file.')}
        </NoticeBand>
      )}
      {!doc.fileId && targets.length > 1 && (
        <div className="flex items-center gap-2 border-b px-4 py-1.5 text-dense">
          <Label id={`folder-${doc.key}`}>{t('settings.ai.knowledge.move.to', 'Folder')}</Label>
          <Select value={doc.folderId} onValueChange={(id) => onFolder(doc.key, id)}>
            <SelectTrigger aria-labelledby={`folder-${doc.key}`} className="w-auto">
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
        </div>
      )}
    </>
  )

  return (
    <>
      {!hidden &&
        inHeader(
          <>
            {before}
            <Button variant="outline" onClick={() => setDialog('ask')}>
              <MessageCircleQuestion aria-hidden />
              {t('settings.ai.knowledge.ask.title', 'Try a question')}
            </Button>
            {canSend && (
              <Button disabled={sending || state.phase === 'conflict'} onClick={() => void send()}>
                <Send aria-hidden />
                {sending
                  ? t('settings.ai.knowledge.sending', 'Sending…')
                  : t('settings.ai.knowledge.send', 'Send for approval')}
              </Button>
            )}
            {menu([
              {
                id: 'rename',
                label: t('settings.ai.knowledge.rename', 'Rename'),
                onSelect: () => setDialog('rename'),
              },
              ...(hasDraft
                ? [
                    {
                      id: 'discard',
                      label: t('settings.ai.knowledge.discard', 'Discard draft'),
                      destructive: true,
                      onSelect: () => setDialog('discard'),
                    },
                  ]
                : []),
            ])}
          </>
        )}
      {comparing !== null ? (
        <>
          {banner}
          <ConflictCompare fileId={doc.fileId} mine={comparing} />
        </>
      ) : (
        <DocumentEditor
          docKey={`${doc.key}:${session.n}`}
          initialText={session.text}
          onChange={change}
          ref={setEditor}
          label={t('settings.ai.knowledge.text', 'Text')}
          placeholder={t(
            'settings.ai.knowledge.placeholder',
            'Write here. The first heading becomes the file name.'
          )}
          autoFocus={!doc.fileId}
          shortcuts={{ 'Mod-s': () => void saver.current?.flush() }}
          mode={mode}
          onMode={onMode}
          banner={banner}
          whenEmpty={<TemplateList onPick={(id) => putText(templateText(id, locale))} />}
        />
      )}
      {active && bar && !hidden ? (
        <SettingsSaveBar
          dirty
          className="rounded-none border-x-0 border-b-0"
          summary={notSaved}
          error={state.phase === 'refused' ? state.reason : null}
          saveDisabled={state.phase === 'refused'}
          onSave={() => void saver.current?.flush()}
          onDiscard={() => {
            now.current.given = true
            dropCopy(owner, now.current.fileId ?? doc.key)
            if (now.current.fileId) void onStartAgain()
            else onGone(doc.key)
          }}
        />
      ) : (
        !hidden && (
          <FileFacts
            file={file}
            folder={folder}
            saved={
              saved && (
                <span aria-live="polite" className="font-medium text-foreground">
                  {saved}
                </span>
              )
            }
            limit={
              <span className={kb > maxBytes ? 'text-destructive' : undefined}>
                {t('settings.ai.knowledge.size', '{size} of {limit}', {
                  size: formatBytes(kb),
                  limit: formatBytes(maxBytes),
                })}
              </span>
            }
          />
        )
      )}
      {dialog === 'rename' && (
        <RenameDialog
          title={t('settings.ai.knowledge.renameFile', 'Rename file')}
          description={
            file?.in_use
              ? t(
                  'settings.ai.knowledge.renameHint',
                  'AI keeps the old name until the new one is approved.'
                )
              : undefined
          }
          value={title}
          maxLength={200}
          onSubmit={rename}
          onClose={() => setDialog(null)}
        />
      )}
      {dialog === 'ask' && (
        <AskSheet
          draft={
            doc.fileId && hasDraft
              ? {
                  fileId: doc.fileId,
                  name: title,
                  save: async () => (await saver.current?.flush()) ?? false,
                }
              : null
          }
          onClose={() => setDialog(null)}
        />
      )}
      <ConfirmDialog
        open={dialog === 'discard'}
        onOpenChange={(o) => !o && setDialog(null)}
        destructive
        title={t('settings.ai.knowledge.discardTitle', 'Discard this draft?')}
        desc={
          file && file.versions.length > 0
            ? t(
                'settings.ai.knowledge.discardDesc',
                'Its text is lost, but the versions of the file stay.'
              )
            : t('settings.ai.knowledge.discardNew', 'The file has no version yet, so it goes too.')
        }
        confirmText={t('settings.ai.knowledge.discard', 'Discard draft')}
        handleConfirm={discard}
      />
    </>
  )
}

/** Their saved text beside mine. */
function ConflictCompare({ fileId, mine }: { fileId: string | null; mine: string }) {
  const { t } = useTranslation()
  const { data } = useKnowledgeFile(fileId)
  const refresh = useKnowledgeRefresh()
  useEffect(() => {
    if (fileId) void refresh(fileId)
  }, [fileId, refresh])
  const diff = useComparison(data?.draft?.text ?? '', mine)
  return (
    <TextCompare
      diff={diff}
      leftLabel={t('settings.ai.knowledge.conflict.saved', 'Saved text')}
      rightLabel={t('settings.ai.knowledge.conflict.myText', 'My text')}
    />
  )
}
