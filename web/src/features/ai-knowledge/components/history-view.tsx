'use client'

import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { ArrowLeft, GitCompareArrows, RotateCcw, X } from 'lucide-react'

import { TextCompare, useComparison } from '@/components/document-workspace/text-compare'
import { StateWord } from '@/components/document-workspace/document-tree'
import { TextPreview } from '@/components/document-workspace/text-preview'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { EmptyState, ErrorState } from '@/features/shared'
import { FilterSelect } from '@/features/shared/components/filter-select'
import { useIsMobile } from '@/hooks/use-mobile'
import { formatDateTime } from '@/lib/app-locale'
import { STATUS_TONE_TEXT } from '@/lib/status-colors'
import { toDisplayText } from '@/lib/untrusted-text'
import { cn } from '@/lib/utils'

import {
  useKnowledgeVersion,
  type KnowledgeFileDetail,
  type KnowledgeVersion,
} from '../api/use-ai-knowledge'
import { versionWord } from '../lib/file-state'

const PAGE = 20
const DRAFT = 'draft'

function useText(fileId: string, id: string, draftText: string) {
  const { data, error } = useKnowledgeVersion(fileId, id === DRAFT ? null : id)
  return id === DRAFT ? { text: draftText, error: undefined } : { text: data?.text, error }
}

/**
 * The versions of a file, one read or two compared; on a phone the list and the
 * text are one screen each. `actions` puts buttons in the page header.
 */
export function HistoryView({
  file,
  draftText,
  onRestore,
  onClose,
  actions,
}: {
  file: KnowledgeFileDetail
  /** What is in the editor now; null without a draft. */
  draftText: string | null
  /** Left out for people who may only read. */
  onRestore?: (version: KnowledgeVersion) => Promise<void>
  onClose: () => void
  actions: (buttons: ReactNode) => ReactNode
}) {
  const { t } = useTranslation()
  const versions = file.versions
  const [shown, setShown] = useState(PAGE)
  const [picked, setPicked] = useState<string>(versions[0]?.id ?? '')
  const [pair, setPair] = useState<{ left: string; right: string } | null>(null)
  const [busy, setBusy] = useState(false)
  const phone = useIsMobile()
  const [reading, setReading] = useState(false)
  const [writer, setWriter] = useState('')
  const [wanted, setWanted] = useState('')
  const [missing, setMissing] = useState('')
  const [jumps, setJumps] = useState(0)
  const list = useRef<HTMLUListElement>(null)
  useEffect(() => {
    if (jumps > 0)
      list.current?.querySelector('[aria-current=true]')?.scrollIntoView?.({ block: 'center' })
  }, [jumps])

  const writers = [...new Map(versions.map((v) => [v.author?.id ?? '', v])).values()]
    .filter((v) => v.author?.name)
    .map((v) => ({ value: v.author?.id ?? '', label: personName(t, v) }))
  const theirs = writer ? versions.filter((v) => v.author?.id === writer) : versions
  // The one that is read, the one in use and the one that waits stay in the
  // list however old they are.
  const kept = [picked, file.in_use?.id, file.waiting?.id]
  const rows = theirs.filter((v, i) => i < shown || kept.includes(v.id))
  const left = theirs.length - rows.length
  const current = versions.find((v) => v.id === picked)
  const inUse = file.in_use
  const against = inUse && inUse.id !== picked ? inUse : versions.find((v) => v.id !== picked)
  const target = pair ? versions.find((v) => v.id === pair.left) : current

  const versionName = (v: KnowledgeVersion) =>
    t('settings.ai.knowledge.version', 'Version {version}', { version: v.version })

  const goTo = (e: FormEvent) => {
    e.preventDefault()
    const found = versions.find((v) => String(v.version) === wanted.trim())
    setMissing(found || wanted.trim() === '' ? '' : wanted.trim())
    if (!found) return
    setWriter('')
    setPicked(found.id)
    setReading(true)
    setJumps((n) => n + 1)
  }

  const restore = async (v: KnowledgeVersion) => {
    setBusy(true)
    try {
      await onRestore?.(v)
    } finally {
      setBusy(false)
    }
  }

  const buttons = (
    <>
      {!pair && current && against && (!phone || reading) && (
        <Button variant="outline" onClick={() => setPair({ left: against.id, right: current.id })}>
          <GitCompareArrows aria-hidden />
          {against.id === inUse?.id
            ? t('settings.ai.knowledge.history.compareInUse', 'Compare with in use')
            : t('settings.ai.knowledge.history.compare', 'Compare')}
        </Button>
      )}
      {onRestore && target && (pair || !phone || reading) && (
        <Button variant="outline" disabled={busy} onClick={() => void restore(target)}>
          <RotateCcw aria-hidden />
          {t('settings.ai.knowledge.history.restore', 'Restore version {version}', {
            version: target.version,
          })}
        </Button>
      )}
      {phone && reading && !pair ? (
        <Button variant="outline" onClick={() => setReading(false)}>
          <ArrowLeft aria-hidden />
          {t('settings.ai.knowledge.history.list', 'All versions')}
        </Button>
      ) : (
        <Button variant="outline" onClick={() => (pair ? setPair(null) : onClose())}>
          <X aria-hidden />
          {pair
            ? t('settings.ai.knowledge.history.closeCompare', 'Close compare')
            : t('settings.ai.knowledge.history.close', 'Close')}
        </Button>
      )}
    </>
  )

  if (versions.length === 0)
    return (
      <>
        {actions(buttons)}
        <EmptyState
          card={false}
          title={t('settings.ai.knowledge.history.none', 'No versions yet')}
          description={t(
            'settings.ai.knowledge.history.noneHint',
            'The first one is made when you send the draft for approval.'
          )}
        />
      </>
    )

  if (pair)
    return (
      <>
        {actions(buttons)}
        <Compare
          file={file}
          draftText={draftText}
          pair={pair}
          onPair={setPair}
          name={versionName}
        />
      </>
    )

  return (
    <>
      {actions(buttons)}
      <div
        hidden={phone && reading}
        className="flex flex-wrap items-center gap-2 border-b px-4 py-1.5 text-dense"
      >
        <span className="me-1 font-semibold">
          {t(
            'settings.ai.knowledge.history.count',
            '{count, plural, one {# version} other {# versions}}',
            { count: versions.length }
          )}
        </span>
        {versions.length > PAGE && (
          <form onSubmit={goTo} className="flex items-center gap-2">
            <Input
              role="searchbox"
              inputMode="numeric"
              aria-label={t('settings.ai.knowledge.history.goTo', 'Go to version')}
              placeholder={t('settings.ai.knowledge.history.goTo', 'Go to version')}
              value={wanted}
              onChange={(e) => {
                setWanted(e.target.value)
                setMissing('')
              }}
              className="w-36"
            />
            <span role="status" className="text-destructive">
              {missing &&
                t('settings.ai.knowledge.history.noSuch', 'No version {version}', {
                  version: toDisplayText(missing),
                })}
            </span>
          </form>
        )}
        {writers.length > 1 && (
          <FilterSelect
            label={t('settings.ai.knowledge.history.writer', 'Written by')}
            allLabel={t('settings.ai.knowledge.history.everyone', 'Everyone')}
            value={writer}
            options={writers}
            onChange={setWriter}
          />
        )}
      </div>
      <div className="grid min-h-0 flex-1 grid-cols-[minmax(16rem,22rem)_minmax(0,1fr)] max-md:grid-cols-1">
        <div
          hidden={phone && reading}
          className="min-h-0 overflow-auto border-e p-2 max-md:border-e-0"
        >
          <ul ref={list}>
            {rows.map((v) => (
              <li key={v.id}>
                <button
                  type="button"
                  aria-current={v.id === picked ? 'true' : undefined}
                  onClick={() => {
                    setPicked(v.id)
                    setReading(true)
                  }}
                  className={cn(
                    'flex min-h-11 w-full cursor-pointer items-center gap-3 rounded-md px-2 py-1 text-start outline-none focus-visible:ring-2 focus-visible:ring-ring',
                    v.id === picked ? 'bg-accent' : 'hover:bg-accent'
                  )}
                >
                  <span className="w-24 shrink-0 text-dense font-semibold">{versionName(v)}</span>
                  <span className="grid min-w-0 flex-1">
                    <span className="truncate text-dense">{personName(t, v)}</span>
                    <span className="text-cap text-muted-foreground">
                      {formatDateTime(v.created_at)}
                    </span>
                  </span>
                  <StateWord state={versionWord(t, v)} />
                </button>
              </li>
            ))}
          </ul>
          {left > 0 && (
            <Button variant="ghost" size="sm" onClick={() => setShown((n) => n + PAGE)}>
              {t('components.documents.showMore', 'Show {count} more, {left} left', {
                count: Math.min(PAGE, left),
                left,
              })}
            </Button>
          )}
        </div>
        {current && (!phone || reading) && <VersionText fileId={file.id} version={current} />}
      </div>
    </>
  )
}

export function personName(
  t: ReturnType<typeof useTranslation>['t'],
  v: Pick<KnowledgeVersion, 'author'>
): string {
  return v.author?.name
    ? toDisplayText(v.author.name)
    : t('settings.ai.knowledge.someoneGone', 'Somebody who left')
}

/** The text of one version, with what is to know about it. */
export function VersionText({ fileId, version }: { fileId: string; version: KnowledgeVersion }) {
  const { t } = useTranslation()
  const box = useRef<HTMLDivElement>(null)
  const { data, error, mutate } = useKnowledgeVersion(fileId, version.id)
  const notes = [
    data?.altered &&
      t(
        'settings.ai.knowledge.altered',
        'This is not the text that was approved. AI gets nothing of it.'
      ),
    data?.rebuilt &&
      t('settings.ai.knowledge.rebuilt', 'Put together from its sections; spacing may differ.'),
    version.rejected_reason &&
      t('settings.ai.knowledge.rejectedBecause', 'Rejected: {reason}', {
        reason: toDisplayText(version.rejected_reason),
      }),
  ].filter(Boolean)
  return (
    <div
      ref={box}
      tabIndex={0}
      role="region"
      aria-label={t('components.documents.preview', 'Preview')}
      className="min-h-0 min-w-0 flex-1 overflow-auto px-6 py-4 outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset max-md:px-4"
    >
      {notes.map((n, i) => (
        <p key={i} className={cn('mb-3 text-dense', STATUS_TONE_TEXT.accepted)}>
          {n}
        </p>
      ))}
      {error ? (
        <ErrorState
          title={t('settings.ai.knowledge.thisVersion', 'this version')}
          error={error}
          onRetry={() => void mutate()}
        />
      ) : data ? (
        <TextPreview text={data.text} root={box} />
      ) : (
        <Skeleton className="h-40 w-full" />
      )}
    </div>
  )
}

function Compare({
  file,
  draftText,
  pair,
  onPair,
  name,
}: {
  file: KnowledgeFileDetail
  draftText: string | null
  pair: { left: string; right: string }
  onPair: (pair: { left: string; right: string }) => void
  name: (v: KnowledgeVersion) => string
}) {
  const { t } = useTranslation()
  const left = useText(file.id, pair.left, draftText ?? '')
  const right = useText(file.id, pair.right, draftText ?? '')
  const diff = useComparison(left.text ?? '', right.text ?? '')
  const draftName = t('settings.ai.knowledge.history.myDraft', 'The draft')
  const label = (id: string) => {
    const v = file.versions.find((x) => x.id === id)
    return v ? name(v) : draftName
  }
  const choice = (side: 'left' | 'right', aria: string) => (
    <Select value={pair[side]} onValueChange={(id) => onPair({ ...pair, [side]: id })}>
      <SelectTrigger aria-label={aria} className="w-auto">
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        {draftText !== null && <SelectItem value={DRAFT}>{draftName}</SelectItem>}
        {file.versions.map((v) => (
          <SelectItem key={v.id} value={v.id}>
            {name(v)}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  )
  const failed = left.error ?? right.error
  return (
    <>
      <div className="flex flex-wrap items-center gap-2 border-b px-3 py-1.5 text-dense">
        {choice('left', t('settings.ai.knowledge.history.left', 'Older text'))}
        <span className="text-muted-foreground">
          {t('settings.ai.knowledge.history.with', 'compared with')}
        </span>
        {choice('right', t('settings.ai.knowledge.history.right', 'Newer text'))}
        <span className="ms-auto text-muted-foreground" aria-live="polite">
          {t(
            'settings.ai.knowledge.history.delta',
            '{added, plural, one {# line} other {# lines}} added, {removed} removed',
            {
              added: diff.added,
              removed: diff.removed,
            }
          )}
        </span>
      </div>
      {failed ? (
        <ErrorState title={t('settings.ai.knowledge.thisVersion', 'this version')} error={failed} />
      ) : left.text === undefined || right.text === undefined ? (
        <Skeleton className="m-4 h-40" />
      ) : (
        <TextCompare diff={diff} leftLabel={label(pair.left)} rightLabel={label(pair.right)} />
      )}
    </>
  )
}
