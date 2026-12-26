'use client'

/**
 * Settings > AI > Knowledge: the folders and files on one side, the open file
 * beside them (server/docs/specs/ai-knowledge-workspace.md). On a phone the
 * list is one screen and a file the next. Every open file stays mounted, so a
 * text that is not saved yet survives a look at another one.
 */

import { useCallback, useMemo, useRef, useState, type DragEvent } from 'react'
import { flushSync } from 'react-dom'
import { BookOpen, ChevronLeft, PanelLeft, Plus, X } from 'lucide-react'

import { DocumentTree } from '@/components/document-workspace/document-tree'
import type { EditorMode } from '@/components/document-workspace/document-editor'
import {
  dropCopy,
  listCopies,
  type CopyOwner,
} from '@/components/document-workspace/lib/unsaved-copy'
import { Button } from '@/components/ui/button'
import { IconButton } from '@/components/ui/icon-button'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { useCurrentTenantId } from '@/context/tenant-provider'
import { ErrorState, NoResultsState, PageHeader, PageStack } from '@/features/shared'
import { LeaveGuard, useDiscardPrompt } from '@/features/shared/components/forms'
import { ListSearch } from '@/features/shared/components/list-search'
import { ResizableSplit } from '@/features/shared/components/resizable-split'
import { useIsMobile, useIsTablet } from '@/hooks/use-mobile'
import { useMyUserId } from '@/hooks/use-my-user-id'
import { useSearchQuery } from '@/hooks/use-search-query'
import { useUrlFilter } from '@/hooks/use-url-param'
import { Permission, useHasPermission } from '@/lib/permissions'
import { toDisplayText } from '@/lib/untrusted-text'
import { cn } from '@/lib/utils'

import {
  KNOWLEDGE_MAX_BYTES,
  useKnowledgeFiles,
  useKnowledgeRefresh,
  useKnowledgeSources,
  type KnowledgeSource,
} from '../api/use-ai-knowledge'
import { fileState, folderState, readersNote, stateWord, takesFiles } from '../lib/file-state'
import type { TemplateId } from '../lib/templates'
import { AddFilesDialog, TEXT_FILE_ENDINGS } from './add-files-dialog'
import type { EditHandle } from './edit-file'
import { FolderDialog } from './folder-dialog'
import { FolderMenu } from './folder-menu'
import { NoticeBand } from './notice-band'
import { OpenFile, type OpenDoc } from './open-file'
import { TemplateList } from './start-panel'

const NEW = 'new-'

/** After making a folder, go on with what needed one. */
type Next = { kind: 'file'; template?: TemplateId } | { kind: 'add'; files: File[] } | null

export function KnowledgeWorkspace() {
  const tenant = useCurrentTenantId()
  const person = useMyUserId()
  const owner = useMemo<CopyOwner>(
    () => ({ space: 'knowledge', tenant: tenant ?? '', person: person ?? '' }),
    [tenant, person]
  )
  // Another organization or person starts with nothing open.
  return <Workspace key={`${owner.tenant}:${owner.person}`} owner={owner} />
}

function Workspace({ owner }: { owner: CopyOwner }) {
  const { t } = useTranslation()
  const canManage = useHasPermission(Permission.AIKnowledgeManage)
  const phone = useIsMobile()
  const tablet = useIsTablet()
  const refresh = useKnowledgeRefresh()
  const [typed, setTyped] = useState('')
  const { term } = useSearchQuery(typed)
  const sources = useKnowledgeSources()
  const all = useKnowledgeFiles()
  const found = useKnowledgeFiles(term)
  const [fileParam, setFileParam] = useUrlFilter('file', '')

  const [docs, setDocs] = useState<OpenDoc[]>([])
  const [activeKey, setActiveKey] = useState<string | null>(null)
  const [titles, setTitles] = useState<Record<string, string>>({})
  const [unsaved, setUnsaved] = useState<Record<string, 'yes' | 'bar'>>({})
  const [mode, setMode] = useState<EditorMode>('split')
  const [listOpen, setListOpen] = useState<boolean | null>(null)
  const [slot, setSlot] = useState<HTMLElement | null>(null)
  const [making, setMaking] = useState<{ next: Next } | null>(null)
  const [adding, setAdding] = useState<File[] | null>(null)
  const [dragging, setDragging] = useState(false)
  const [closing, setClosing] = useState<string | null>(null)
  const [left, setLeft] = useState(() => listCopies(owner).filter((id) => id.startsWith(NEW)))
  const handles = useRef<Record<string, EditHandle>>({})
  const picker = useRef<HTMLInputElement>(null)

  const folders = useMemo(() => sources.data ?? [], [sources.data])
  const files = useMemo(() => all.data?.data ?? [], [all.data])
  const usable = folders.filter(takesFiles)
  const maxBytes = all.data?.max_bytes ?? KNOWLEDGE_MAX_BYTES

  // The address names the open file: following a link or going back opens it.
  const [followed, setFollowed] = useState<string | null>(null)
  if (fileParam !== followed) {
    setFollowed(fileParam)
    const open = docs.find((d) => d.fileId === fileParam)
    // Our own change of the address arrives here too: then it is open already.
    const here = docs.find((d) => d.key === activeKey)?.fileId ?? ''
    if (fileParam === here) {
      // nothing to do
    } else if (open) setActiveKey(open.key)
    else if (fileParam) {
      setDocs((d) => [...d, { key: fileParam, fileId: fileParam, folderId: '' }])
      setActiveKey(fileParam)
    } else setActiveKey(null)
  }

  // The address tells its readers at once, before updates that wait their turn:
  // the open files are up to date first, or the page would open one twice.
  const show = (doc: OpenDoc | null, change?: (docs: OpenDoc[]) => OpenDoc[]) => {
    flushSync(() => {
      if (change) setDocs(change)
      setActiveKey(doc?.key ?? null)
    })
    setFileParam(doc?.fileId ?? '')
  }
  const openFile = (id: string) => {
    const open = docs.find((d) => d.fileId === id)
    if (open) return show(open)
    const doc: OpenDoc = { key: id, fileId: id, folderId: '' }
    show(doc, (d) => [...d, doc])
  }
  const activeDoc = docs.find((d) => d.key === activeKey) ?? null
  const activeFolder =
    files.find((f) => f.id === activeDoc?.fileId)?.source_id ?? activeDoc?.folderId ?? ''
  const homeFolder = usable.find((f) => f.id === activeFolder)?.id ?? usable[0]?.id ?? ''

  const newFile = (template?: TemplateId, folderId = homeFolder, key?: string) => {
    if (!folderId) return setMaking({ next: { kind: 'file', template } })
    const doc: OpenDoc = {
      key: key ?? `${NEW}${crypto.randomUUID()}`,
      fileId: null,
      folderId,
      template,
      putBack: key !== undefined,
    }
    show(doc, (d) => [...d, doc])
  }
  const add = (list: FileList | null) => {
    const chosen = [...(list ?? [])]
    if (chosen.length === 0) return
    if (homeFolder) setAdding(chosen)
    else setMaking({ next: { kind: 'add', files: chosen } })
  }
  const folderMade = async (folder: KnowledgeSource) => {
    const next = making?.next
    setMaking(null)
    await refresh()
    if (next?.kind === 'add') setAdding(next.files)
    else newFile(next?.kind === 'file' ? next.template : undefined, folder.id)
  }

  const drop = (key: string) => {
    const at = docs.findIndex((d) => d.key === key)
    const rest = docs.filter((d) => d.key !== key)
    setUnsaved((u) => Object.fromEntries(Object.entries(u).filter(([k]) => k !== key)))
    if (key === activeKey)
      show(phone ? null : (rest[Math.min(at, rest.length - 1)] ?? null), () => rest)
    else setDocs(rest)
  }
  const { requestClose, prompt } = useDiscardPrompt(
    () => true,
    () => {
      if (!closing) return
      handles.current[closing]?.forget()
      drop(closing)
    }
  )
  const close = async (key: string) => {
    const h = handles.current[key]
    if (!h || (await h.flush())) return drop(key)
    setClosing(key)
    requestClose()
  }

  const onHandle = useCallback((key: string, h: EditHandle | null) => {
    if (h) handles.current[key] = h
    else delete handles.current[key]
  }, [])
  const onUnsaved = useCallback((key: string, state: 'no' | 'yes' | 'bar') => {
    setUnsaved((u) => {
      if (state === 'no')
        return key in u ? Object.fromEntries(Object.entries(u).filter(([k]) => k !== key)) : u
      return u[key] === state ? u : { ...u, [key]: state }
    })
  }, [])
  const onTitle = useCallback(
    (key: string, title: string) =>
      setTitles((s) => (s[key] === title ? s : { ...s, [key]: title })),
    []
  )

  if (sources.error && !sources.data)
    return (
      <PageStack>
        <PageHeader title={t('settings.ai.knowledge.title', 'Knowledge')} />
        <ErrorState
          title={t('settings.ai.knowledge.title', 'Knowledge')}
          error={sources.error}
          onRetry={() => void sources.mutate()}
        />
      </PageStack>
    )

  const loading = sources.data === undefined || (all.data === undefined && !all.error)
  const nothing = !loading && files.length === 0 && docs.length === 0
  const showList = phone ? activeDoc === null : (listOpen ?? !tablet)
  const titleOf = (d: OpenDoc) =>
    toDisplayText(
      titles[d.key] ||
        files.find((f) => f.id === d.fileId)?.title ||
        t('settings.ai.knowledge.newFile', 'New file')
    )
  const waitingIn = (id: string) => files.filter((f) => f.source_id === id && f.waiting).length
  const shownFiles = term ? (found.data?.data ?? []) : files

  const list = (
    <div className="flex h-full min-h-0 flex-col">
      <div className="p-2">
        <ListSearch
          value={typed}
          onChange={setTyped}
          placeholder={t('settings.ai.knowledge.search', 'Search name or text')}
        />
      </div>
      <div className="min-h-0 flex-1 overflow-auto px-2 pb-2">
        {term && found.data && shownFiles.length === 0 ? (
          <NoResultsState card={false} onClearFilters={() => setTyped('')} />
        ) : (
          <DocumentTree
            label={t('settings.ai.knowledge.files', 'Files')}
            searching={term !== ''}
            activeId={activeDoc?.fileId ?? null}
            onOpen={openFile}
            folders={folders.map((f) => {
              const n = waitingIn(f.id)
              return {
                id: f.id,
                name: f.name,
                note: readersNote(t, f),
                foldedNote:
                  n > 0
                    ? t('settings.ai.knowledge.waitingCount', '{count} waiting', { count: n })
                    : undefined,
                state: folderState(t, f),
              }
            })}
            files={shownFiles.map((f) => ({
              id: f.id,
              folderId: f.source_id,
              name:
                f.title ||
                t('settings.ai.knowledge.closedDraft', 'Draft by {name}', {
                  name:
                    f.draft?.updated_by?.name || t('settings.ai.knowledge.somebody', 'Somebody'),
                }),
              state: stateWord(t, fileState(f)),
            }))}
            folderMenu={
              canManage
                ? (row) => {
                    const folder = folders.find((f) => f.id === row.id)
                    return (
                      folder && (
                        <FolderMenu
                          folder={folder}
                          onNewFile={() => newFile(undefined, folder.id)}
                        />
                      )
                    )
                  }
                : undefined
            }
          />
        )}
        {canManage && !term && (
          <div className="mt-3 flex flex-wrap gap-2 border-t pt-3">
            <Button variant="outline" onClick={() => newFile()}>
              <Plus aria-hidden />
              {t('settings.ai.knowledge.newFile', 'New file')}
            </Button>
            <Button variant="outline" onClick={() => setMaking({ next: null })}>
              {t('settings.ai.knowledge.folder.title', 'New folder')}
            </Button>
          </div>
        )}
      </div>
      {canManage && (
        <div className="p-2">
          <button
            type="button"
            onClick={() => picker.current?.click()}
            className="flex min-h-9 w-full cursor-pointer items-center justify-center rounded-md border border-dashed px-2 text-cap text-muted-foreground outline-none hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring pointer-coarse:min-h-11"
          >
            {phone
              ? t('settings.ai.knowledge.add.choose', 'Add .md or .txt files')
              : t('settings.ai.knowledge.add.drop', 'Drop .md or .txt files here')}
          </button>
        </div>
      )}
    </div>
  )

  const openDocs = docs.map((d) => (
    <OpenFile
      key={d.key}
      doc={d}
      active={d.key === activeKey}
      folders={folders}
      maxBytes={maxBytes}
      canManage={canManage}
      owner={owner}
      mode={mode}
      onMode={setMode}
      actionsSlot={slot}
      onHandle={onHandle}
      onUnsaved={onUnsaved}
      onTitle={onTitle}
      onCreated={(key, fileId) => {
        flushSync(() => setDocs((all) => all.map((x) => (x.key === key ? { ...x, fileId } : x))))
        if (key === activeKey) {
          setFileParam(fileId)
        }
      }}
      onFolder={(key, folderId) =>
        setDocs((all) => all.map((x) => (x.key === key ? { ...x, folderId } : x)))
      }
      onGone={drop}
    />
  ))

  const detail = (
    <div className="flex h-full min-h-0 min-w-0 flex-col">
      {!phone && docs.length > 0 && (
        <div className="flex items-stretch border-b">
          {tablet && (
            <IconButton
              variant="ghost"
              label={
                showList
                  ? t('settings.ai.knowledge.hideFiles', 'Hide files')
                  : t('settings.ai.knowledge.showFiles', 'Show files')
              }
              aria-expanded={showList}
              className="m-0.5"
              onClick={() => setListOpen(!showList)}
            >
              <PanelLeft aria-hidden />
            </IconButton>
          )}
          <div
            role="tablist"
            aria-label={t('settings.ai.knowledge.openFiles', 'Open files')}
            className="flex min-w-0 flex-1 overflow-x-auto"
          >
            {docs.map((d) => {
              const on = d.key === activeKey
              const title = titleOf(d)
              return (
                <div
                  key={d.key}
                  role="presentation"
                  className={cn(
                    'flex h-9 shrink-0 items-center border-e border-b-2 ps-3 pe-1',
                    on
                      ? 'border-b-foreground font-semibold'
                      : 'border-b-transparent text-muted-foreground'
                  )}
                >
                  <button
                    type="button"
                    role="tab"
                    id={`tab-${d.key}`}
                    aria-controls={`panel-${d.key}`}
                    aria-selected={on}
                    tabIndex={on ? 0 : -1}
                    onClick={() => show(d)}
                    onKeyDown={(e) => {
                      const step = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0
                      const next = step && docs[docs.indexOf(d) + step]
                      if (!next) return
                      e.preventDefault()
                      show(next)
                      document.getElementById(`tab-${next.key}`)?.focus()
                    }}
                    className="max-w-56 cursor-pointer truncate rounded-sm text-body outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    {title}
                    {unsaved[d.key] && (
                      <span className="sr-only">
                        {t('settings.ai.knowledge.notSavedYet', ', not saved yet')}
                      </span>
                    )}
                  </button>
                  <IconButton
                    variant="ghost"
                    size="xs"
                    label={t('settings.ai.knowledge.closeFile', 'Close {name}', { name: title })}
                    className="ms-1"
                    onClick={() => void close(d.key)}
                  >
                    <X aria-hidden />
                  </IconButton>
                </div>
              )
            })}
          </div>
        </div>
      )}
      {openDocs}
      {!activeDoc && !phone && (
        <div className="min-h-0 flex-1 overflow-auto p-6">
          {canManage ? (
            <div className="grid gap-4">
              <p className="text-body text-muted-foreground">
                {t('settings.ai.knowledge.pick', 'Choose a file, or start a new one.')}
              </p>
              <TemplateList onPick={newFile} />
            </div>
          ) : (
            <p className="text-body text-muted-foreground">
              {t('settings.ai.knowledge.pickRead', 'Choose a file to read it.')}
            </p>
          )}
        </div>
      )}
    </div>
  )

  const start = (
    <div className="grid h-full content-center justify-items-center gap-6 overflow-auto p-6">
      <div className="grid justify-items-center gap-3 text-center">
        <BookOpen aria-hidden className="size-6 text-muted-foreground" />
        <h2 className="text-section">
          {canManage
            ? t('settings.ai.knowledge.start.title', 'Write what AI needs to know about this place')
            : t('settings.ai.knowledge.start.reader', 'There is nothing to read yet')}
        </h2>
        {canManage && (
          <div className="flex flex-wrap justify-center gap-2">
            <Button onClick={() => newFile()}>
              <Plus aria-hidden />
              {t('settings.ai.knowledge.newFile', 'New file')}
            </Button>
            <Button variant="outline" onClick={() => picker.current?.click()}>
              {t('settings.ai.knowledge.add.choose', 'Add .md or .txt files')}
            </Button>
          </div>
        )}
      </div>
      {canManage && (
        <div className="w-full">
          <TemplateList onPick={newFile} />
        </div>
      )}
    </div>
  )

  const activeBar = activeKey !== null && unsaved[activeKey] === 'bar'
  const dropTarget = canManage
    ? {
        onDragOver: (e: DragEvent) => {
          if (!e.dataTransfer.types.includes('Files')) return
          e.preventDefault()
          setDragging(true)
        },
        onDragLeave: (e: DragEvent) => {
          if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setDragging(false)
        },
        onDrop: (e: DragEvent) => {
          if (!e.dataTransfer.types.includes('Files')) return
          e.preventDefault()
          setDragging(false)
          add(e.dataTransfer.files)
        },
      }
    : {}

  return (
    <PageStack>
      {phone && activeDoc && (
        <Button variant="ghost" size="sm" className="-ms-2 self-start" onClick={() => show(null)}>
          <ChevronLeft aria-hidden />
          {t('settings.ai.knowledge.allFiles', 'All files')}
        </Button>
      )}
      <PageHeader
        title={
          phone && activeDoc ? titleOf(activeDoc) : t('settings.ai.knowledge.title', 'Knowledge')
        }
      >
        <div ref={setSlot} className="contents" />
      </PageHeader>
      {canManage && left.length > 0 && usable.length > 0 && (
        <NoticeBand
          title={t('settings.ai.knowledge.copy.new', 'A file you began was not saved')}
          actions={
            <>
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  newFile(undefined, homeFolder, left[0])
                  setLeft((l) => l.slice(1))
                }}
              >
                {t('settings.ai.knowledge.copy.open', 'Open it')}
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  dropCopy(owner, left[0])
                  setLeft((l) => l.slice(1))
                }}
              >
                {t('settings.ai.knowledge.copy.drop', 'Delete it')}
              </Button>
            </>
          }
        />
      )}
      <div
        {...dropTarget}
        data-testid="knowledge-frame"
        className={cn(
          'h-[calc(100dvh-var(--app-header-h,3.5rem)-8rem)] min-h-96 min-w-0 overflow-hidden rounded-lg border bg-card',
          // One more line stands above an open file: the way back to the list.
          phone && activeDoc && 'h-[calc(100dvh-var(--app-header-h,3.5rem)-10rem)] min-h-[28rem]',
          dragging && 'border-ring ring-2 ring-ring'
        )}
      >
        {loading ? (
          <div className="grid gap-3 p-4" aria-busy>
            <Skeleton className="h-8 w-64" />
            <Skeleton className="h-8 w-56" />
            <Skeleton className="h-8 w-60" />
          </div>
        ) : nothing ? (
          start
        ) : (
          <ResizableSplit
            fill
            only={phone ? (showList ? 'start' : 'detail') : showList ? undefined : 'detail'}
            storageKey="openctem:knowledge-list-width"
            defaultWidth={264}
            minWidth={224}
            maxFraction={0.4}
            handleLabel={t('settings.ai.knowledge.resize', 'Resize the file list')}
            start={list}
          >
            {detail}
          </ResizableSplit>
        )}
      </div>
      <input
        ref={picker}
        type="file"
        multiple
        hidden
        accept={TEXT_FILE_ENDINGS.join(',')}
        onChange={(e) => {
          add(e.target.files)
          e.target.value = ''
        }}
      />
      {making && <FolderDialog onClose={() => setMaking(null)} onCreated={folderMade} />}
      {adding && (
        <AddFilesDialog
          chosen={adding}
          folders={usable}
          folderId={homeFolder}
          files={files}
          maxBytes={maxBytes}
          onClose={() => setAdding(null)}
          onAdded={() => void refresh()}
        />
      )}
      <LeaveGuard dirty={Object.keys(unsaved).length > 0 && !activeBar} />
      {prompt}
    </PageStack>
  )
}
