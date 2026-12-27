'use client'

import { useState, useCallback, useRef } from 'react'
import Image from 'next/image'
import { toast } from 'sonner'
import {
  Plus,
  FileText,
  ExternalLink,
  Calendar,
  User,
  Loader2,
  X,
  Trash2,
  Paperclip,
  Link2,
} from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { Input } from '@/components/ui/input'
import { IconButton } from '@/components/ui/icon-button'
import { Textarea } from '@/components/ui/textarea'
import { usePermissions } from '@/context/permission-provider'
import { getErrorMessage } from '@/lib/api/error-handler'
import {
  useFindingEvidenceNotes,
  useAddFindingEvidence,
  useDeleteFindingEvidence,
  isUploadedFileRecord,
  type FindingEvidenceNote,
} from '../../api/use-finding-evidence'
import { SafeExternalLink } from '@/components/safe-external-link'
import { safeImageSrc } from '@/lib/safe-href'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { confirmName } from '@/lib/confirm-name'
import { useTranslation } from '@/context/i18n-provider'
import { del } from '@/lib/api/client'
import { formatBytes } from '@/lib/format-metric'
import { openAttachmentDownload } from '@/features/pentest/lib/attachment-download'
import {
  EVIDENCE_TYPES,
  evidenceRejection,
  uploadEvidence,
} from '@/features/pentest/lib/upload-evidence'
import {
  FlaggedAttachmentRow,
  isMalwareFlagged,
} from '@/features/pentest/components/flagged-attachment'
import { UploadedPictures, isInlinePicture } from '@/features/pentest/components/uploaded-pictures'
import type { FindingAttachment } from '../../api/use-finding-attachments'
import { formatDate as localeFormatDate } from '@/lib/app-locale'
import { DetailSectionBlock } from '@/features/shared/components/detail/detail-section-block'

function formatDate(dateString: string, _locale: string): string {
  const d = new Date(dateString)
  return Number.isNaN(d.getTime())
    ? dateString
    : localeFormatDate(d, {
        month: 'short',
        day: 'numeric',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
      })
}

/** Uploader display: prefer the resolved name, fall back to the UUID, then "Unknown". */
function uploaderLabel(
  note: FindingEvidenceNote,
  t: ReturnType<typeof useTranslation>['t']
): string {
  const name = note.uploaded_by_name?.trim()
  if (name) return name
  const id = note.uploaded_by?.trim()
  return id || t('findings.manualEvidence.unknown', 'Unknown')
}

/** One line of the evidence list: what it is, what it says, and its bin. */
function EvidenceRow({
  icon: Icon,
  children,
  action,
}: {
  icon: typeof FileText
  children: React.ReactNode
  action?: React.ReactNode
}) {
  return (
    <div data-slot="evidence-row" className="flex items-start gap-3 rounded-lg border p-3">
      <span className="bg-muted flex h-8 w-8 shrink-0 items-center justify-center rounded">
        <Icon className="h-4 w-4" aria-hidden />
      </span>
      <div className="min-w-0 flex-1">{children}</div>
      {action}
    </div>
  )
}

function NoteCard({
  note,
  canWrite,
  onDelete,
  isDeleting,
}: {
  note: FindingEvidenceNote
  canWrite: boolean
  onDelete: (note: FindingEvidenceNote) => void
  isDeleting: boolean
}) {
  const { t, locale } = useTranslation()
  const hasUrl = !!note.url
  // "note" is the plain default: the icon already says it.
  const type = note.type?.trim().toLowerCase() === 'note' ? '' : note.type
  return (
    <EvidenceRow
      icon={FileText}
      action={
        canWrite && (
          <IconButton
            label={t('findings.manualEvidence.deleteAria', 'Delete evidence note')}
            size="icon-sm"
            variant="ghost"
            disabled={isDeleting}
            onClick={() => onDelete(note)}
          >
            <Trash2 />
          </IconButton>
        )
      }
    >
      <div className="space-y-1">
        {note.description !== note.url && (
          <p className="text-sm whitespace-pre-wrap break-words">{note.description}</p>
        )}
        {hasUrl && (
          <SafeExternalLink
            href={note.url}
            className="inline-flex items-center gap-1 text-sm text-primary hover:underline break-words"
          >
            {note.url}
            <ExternalLink className="h-3 w-3 shrink-0" />
          </SafeExternalLink>
        )}
        <div className="text-muted-foreground flex flex-wrap items-center gap-2 text-xs">
          {type && (
            <Badge variant="outline" className="text-xs">
              {type}
            </Badge>
          )}
          <span className="flex items-center gap-1">
            <Calendar className="h-3 w-3" />
            {formatDate(note.created_at, locale)}
          </span>
          <span className="flex items-center gap-1">
            <User className="h-3 w-3" />
            {uploaderLabel(note, t)}
          </span>
        </div>
      </div>
    </EvidenceRow>
  )
}

function FileRow({
  file,
  onDelete,
}: {
  file: FindingAttachment
  onDelete?: (file: FindingAttachment) => void
}) {
  const { t, locale } = useTranslation()
  if (isMalwareFlagged(file)) {
    return (
      <FlaggedAttachmentRow filename={file.filename} url={file.url} signature={file.scan_result} />
    )
  }
  return (
    <EvidenceRow
      icon={Paperclip}
      action={
        onDelete && (
          <IconButton
            label={t('findings.evidenceEditor.deleteNamed', 'Delete {name}', {
              name: file.filename,
            })}
            size="icon-sm"
            variant="ghost"
            onClick={() => onDelete(file)}
          >
            <Trash2 />
          </IconButton>
        )
      }
    >
      <SafeExternalLink
        href={file.url}
        onClick={(e) => {
          e.preventDefault()
          void openAttachmentDownload(file.url)
        }}
        className="block space-y-1"
      >
        <span className="block truncate text-sm font-medium">{file.filename}</span>
        <span className="text-muted-foreground flex flex-wrap items-center gap-2 text-xs">
          {file.created_at && (
            <span className="flex items-center gap-1">
              <Calendar className="h-3 w-3" />
              {formatDate(file.created_at, locale)}
            </span>
          )}
          <span>{formatBytes(file.size)}</span>
        </span>
      </SafeExternalLink>
    </EvidenceRow>
  )
}

interface PendingFile {
  key: string
  file: File
  /** A data address of a picture, for its thumbnail. */
  preview?: string
}

/**
 * The one editor for a finding's evidence: what was seen, files (picked,
 * dropped or pasted) and a link. Text and files are saved by separate
 * requests; what fails stays in the editor and is named.
 */
function EvidenceEditor({
  findingId,
  takesFiles,
  onClose,
  onNoteSaved,
  onFilesChanged,
}: {
  findingId: string
  takesFiles: boolean
  onClose: () => void
  onNoteSaved: () => void
  onFilesChanged?: () => void
}) {
  const { t } = useTranslation()
  const { trigger: addEvidence } = useAddFindingEvidence(findingId)
  const [text, setText] = useState('')
  const [link, setLink] = useState('')
  const [linkOpen, setLinkOpen] = useState(false)
  const [pending, setPending] = useState<PendingFile[]>([])
  const [problem, setProblem] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const input = useRef<HTMLInputElement>(null)
  const nextKey = useRef(0)

  const take = (files: File[]) => {
    const refused: string[] = []
    const taken: PendingFile[] = []
    for (const file of files) {
      const why = evidenceRejection(file)
      if (why === 'too_large') {
        refused.push(
          t('findings.evidenceEditor.tooLarge', '{name} is over 10 MB.', { name: file.name })
        )
      } else if (why) {
        refused.push(
          t('findings.evidenceEditor.unsupported', '{name} is not a supported type.', {
            name: file.name,
          })
        )
      } else {
        taken.push({ key: String(nextKey.current++), file })
      }
    }
    setProblem(refused.length ? refused.join(' ') : null)
    setPending((prev) => [...prev, ...taken])
    for (const { key, file } of taken) {
      if (!isInlinePicture({ content_type: file.type })) continue
      const reader = new FileReader()
      reader.onload = () =>
        setPending((prev) =>
          prev.map((p) => (p.key === key ? { ...p, preview: String(reader.result) } : p))
        )
      reader.readAsDataURL(file)
    }
  }

  const description = text.trim()
  const url = linkOpen ? link.trim() : ''
  const nothing = !description && !url && pending.length === 0

  const save = async () => {
    setSaving(true)
    setProblem(null)
    const failed: string[] = []

    if (description || url) {
      try {
        // The API asks for a description: a link alone is its own.
        await addEvidence({ description: description || url, ...(url && { url }) })
        setText('')
        setLink('')
        setLinkOpen(false)
        onNoteSaved()
      } catch {
        if (description) failed.push(t('findings.evidenceEditor.theText', 'the text'))
        if (url) failed.push(t('findings.evidenceEditor.theLink', 'the link'))
      }
    }

    let uploaded = false
    for (const { key, file } of pending) {
      try {
        await uploadEvidence(file, {
          contextType: 'finding',
          contextId: findingId,
          failedMessage: (status) => `HTTP ${status}`,
        })
        uploaded = true
        setPending((prev) => prev.filter((p) => p.key !== key))
      } catch {
        failed.push(file.name)
      }
    }
    if (uploaded) onFilesChanged?.()

    setSaving(false)
    if (failed.length === 0) {
      onClose()
      return
    }
    setProblem(
      t('findings.evidenceEditor.notSaved', 'Not saved: {what}. Try again.', {
        what: failed.join(', '),
      })
    )
  }

  return (
    <div className="space-y-2">
      <Textarea
        autoFocus
        aria-label={t('findings.evidenceEditor.placeholder', 'What did you see?')}
        placeholder={t('findings.evidenceEditor.placeholder', 'What did you see?')}
        value={text}
        rows={4}
        disabled={saving}
        onChange={(e) => setText(e.target.value)}
        onPaste={(e) => {
          const files = Array.from(e.clipboardData.files ?? [])
          if (!takesFiles || files.length === 0) return
          e.preventDefault()
          take(files)
        }}
        onDragOver={(e) => {
          if (takesFiles) e.preventDefault()
        }}
        onDrop={(e) => {
          const files = Array.from(e.dataTransfer.files ?? [])
          if (!takesFiles || files.length === 0) return
          e.preventDefault()
          take(files)
        }}
      />

      {pending.length > 0 && (
        <ul className="flex flex-wrap gap-2">
          {pending.map((p) => (
            <li key={p.key} className="flex max-w-full items-center gap-2 rounded-md border p-1">
              {p.preview ? (
                <Image
                  src={safeImageSrc(p.preview) ?? ''}
                  alt=""
                  width={48}
                  height={32}
                  unoptimized
                  className="h-8 w-12 shrink-0 rounded-sm object-cover"
                />
              ) : (
                <Paperclip className="text-muted-foreground ms-1 h-4 w-4 shrink-0" aria-hidden />
              )}
              <span className="truncate text-sm">{p.file.name}</span>
              <IconButton
                label={t('findings.evidenceEditor.removeFile', 'Remove {name}', {
                  name: p.file.name,
                })}
                size="icon-sm"
                variant="ghost"
                disabled={saving}
                onClick={() => setPending((prev) => prev.filter((x) => x.key !== p.key))}
              >
                <X />
              </IconButton>
            </li>
          ))}
        </ul>
      )}

      {linkOpen && (
        <Input
          autoFocus
          type="url"
          inputMode="url"
          aria-label={t('findings.evidenceEditor.linkLabel', 'Link')}
          placeholder="https://"
          value={link}
          disabled={saving}
          onChange={(e) => setLink(e.target.value)}
        />
      )}

      {problem && (
        <p role="alert" className="text-destructive text-sm">
          {problem}
        </p>
      )}

      <div className="flex flex-wrap items-center gap-2">
        {takesFiles && (
          <>
            <input
              ref={input}
              type="file"
              multiple
              hidden
              data-testid="evidence-file-input"
              accept={Array.from(EVIDENCE_TYPES).join(',')}
              onChange={(e) => {
                take(Array.from(e.target.files ?? []))
                e.target.value = ''
              }}
            />
            <Button
              type="button"
              size="sm"
              variant="ghost"
              disabled={saving}
              onClick={() => input.current?.click()}
            >
              <Paperclip />
              <span className="max-sm:sr-only">
                {t('findings.evidenceEditor.attach', 'Attach file')}
              </span>
            </Button>
          </>
        )}
        {!linkOpen && (
          <Button
            type="button"
            size="sm"
            variant="ghost"
            disabled={saving}
            onClick={() => setLinkOpen(true)}
          >
            <Link2 />
            <span className="max-sm:sr-only">
              {t('findings.evidenceEditor.addLink', 'Add link')}
            </span>
          </Button>
        )}
        <div className="ms-auto flex items-center gap-2">
          <Button type="button" size="sm" variant="ghost" disabled={saving} onClick={onClose}>
            {t('common.cancel', 'Cancel')}
          </Button>
          <Button type="button" size="sm" disabled={saving || nothing} onClick={() => void save()}>
            {saving && <Loader2 className="animate-spin" />}
            {t('findings.evidenceEditor.submit', 'Add')}
          </Button>
        </div>
      </div>
    </div>
  )
}

interface ManualEvidenceNotesSectionProps {
  findingId: string
  /** Whether this finding's source takes uploaded files. */
  takesFiles?: boolean
  /** The files already on the finding. */
  files?: FindingAttachment[]
  onFilesChanged?: () => void
}

type Item = { at: string; note: FindingEvidenceNote } | { at: string; file: FindingAttachment }

/** Notes and files newest first; neighbouring pictures share one tile grid. */
function evidenceRows(notes: FindingEvidenceNote[], files: FindingAttachment[]) {
  const items: Item[] = [
    ...notes.map((note) => ({ at: note.created_at, note })),
    ...files.map((file) => ({ at: file.created_at ?? '', file })),
  ].sort((a, b) => (Date.parse(b.at) || 0) - (Date.parse(a.at) || 0))

  const rows: (Item | { pictures: FindingAttachment[] })[] = []
  for (const item of items) {
    if ('file' in item && isInlinePicture(item.file) && !isMalwareFlagged(item.file)) {
      const last = rows[rows.length - 1]
      if (last && 'pictures' in last) last.pictures.push(item.file)
      else rows.push({ pictures: [item.file] })
    } else {
      rows.push(item)
    }
  }
  return rows
}

/**
 * A finding's evidence: the notes and files people added, and (with
 * findings:write) the editor to add more.
 */
export function ManualEvidenceNotesSection({
  findingId,
  takesFiles = false,
  files = [],
  onFilesChanged,
}: ManualEvidenceNotesSectionProps) {
  const { t } = useTranslation()
  const { hasPermission } = usePermissions()
  const canWrite = hasPermission('findings:write')

  const { data, mutate } = useFindingEvidenceNotes(findingId)
  const { trigger: deleteEvidence, isMutating: isDeleting } = useDeleteFindingEvidence(findingId)

  const [editing, setEditing] = useState(false)
  const [noteToDelete, setNoteToDelete] = useState<FindingEvidenceNote | null>(null)
  const [fileToDelete, setFileToDelete] = useState<FindingAttachment | null>(null)
  const [removingFile, setRemovingFile] = useState(false)

  const records = data?.data ?? []
  const notes = takesFiles ? records.filter((r) => !isUploadedFileRecord(r)) : records
  const count = notes.length + files.length
  const handleConfirmDelete = useCallback(async () => {
    if (!noteToDelete) return
    try {
      await deleteEvidence(noteToDelete.id)
      toast.success(t('findings.manualEvidence.deleted', 'Evidence deleted'))
      setNoteToDelete(null)
      void mutate()
    } catch (error) {
      toast.error(
        getErrorMessage(
          error,
          t('findings.manualEvidence.deleteFailed', 'Failed to delete evidence')
        )
      )
    }
  }, [noteToDelete, deleteEvidence, mutate, t])

  const removeFile = async () => {
    if (!fileToDelete) return
    setRemovingFile(true)
    try {
      await del(`/api/v1/attachments/${fileToDelete.id}`)
      toast.success(t('findings.manualEvidence.deleted', 'Evidence deleted'))
      setFileToDelete(null)
      onFilesChanged?.()
    } catch (error) {
      toast.error(
        getErrorMessage(
          error,
          t('findings.manualEvidence.deleteFailed', 'Failed to delete evidence')
        )
      )
    }
    setRemovingFile(false)
  }

  return (
    <DetailSectionBlock
      title={t('findings.evidenceTab.evidenceN', 'Evidence')}
      count={count > 0 ? count : undefined}
      actions={
        canWrite && !editing ? (
          <Button size="sm" variant="outline" onClick={() => setEditing(true)}>
            <Plus />
            {t('findings.evidenceEditor.add', 'Add evidence')}
          </Button>
        ) : undefined
      }
    >
      <div className="space-y-3">
        {canWrite && editing && (
          <EvidenceEditor
            findingId={findingId}
            takesFiles={takesFiles}
            onClose={() => setEditing(false)}
            onNoteSaved={() => void mutate()}
            onFilesChanged={onFilesChanged}
          />
        )}

        {count > 0 && (
          <div className="space-y-2">
            {evidenceRows(notes, files).map((row) => {
              if ('pictures' in row) {
                return (
                  <UploadedPictures
                    key={row.pictures[0].id}
                    pictures={row.pictures}
                    onDelete={canWrite ? (p) => setFileToDelete(p as FindingAttachment) : undefined}
                  />
                )
              }
              if ('note' in row) {
                return (
                  <NoteCard
                    key={row.note.id}
                    note={row.note}
                    canWrite={canWrite}
                    onDelete={setNoteToDelete}
                    isDeleting={isDeleting && noteToDelete?.id === row.note.id}
                  />
                )
              }
              return (
                <FileRow
                  key={row.file.id}
                  file={row.file}
                  onDelete={canWrite ? setFileToDelete : undefined}
                />
              )
            })}
          </div>
        )}

        {!canWrite && count === 0 && (
          <p className="text-muted-foreground text-sm">
            {t(
              'findings.evidenceTab.emptyDesc',
              'No evidence has been attached to this finding yet.'
            )}
          </p>
        )}

        <ConfirmDialog
          open={!!noteToDelete}
          onOpenChange={(open) => {
            if (!open && !isDeleting) setNoteToDelete(null)
          }}
          destructive
          title={t('confirm.evidenceNote.deleteTitle', 'Delete this evidence note?')}
          desc={t(
            'confirm.evidenceNote.deleteDesc',
            "The note and its link are permanently removed from the finding's evidence. The finding itself is not changed."
          )}
          typeToConfirm={
            noteToDelete ? confirmName(noteToDelete.description, noteToDelete.id) : undefined
          }
          confirmText={
            isDeleting ? (
              <>
                <Loader2 className="me-2 h-4 w-4 animate-spin" />
                {t('confirm.deleting', 'Deleting…')}
              </>
            ) : (
              t('confirm.evidenceNote.deleteButton', 'Delete note')
            )
          }
          isLoading={isDeleting}
          handleConfirm={() => handleConfirmDelete()}
        />
        <ConfirmDialog
          open={!!fileToDelete}
          onOpenChange={(open) => {
            if (!open && !removingFile) setFileToDelete(null)
          }}
          destructive
          title={t('findings.evidenceEditor.deleteFileTitle', 'Delete this file?')}
          desc={t(
            'findings.evidenceEditor.deleteFileDesc',
            '{name} is permanently removed from the finding.',
            { name: fileToDelete?.filename ?? '' }
          )}
          confirmText={t('findings.evidenceEditor.deleteFile', 'Delete file')}
          isLoading={removingFile}
          handleConfirm={() => void removeFile()}
        />
      </div>
    </DetailSectionBlock>
  )
}
