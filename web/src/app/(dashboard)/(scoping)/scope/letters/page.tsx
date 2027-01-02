'use client'

/**
 * Scoping › Scope › Letters (RFC-065 §13): the organization's letters of
 * authorization. Uploading a letter authorizes nothing by itself; scope
 * entries naming it (authorization source "letter of authorization") go
 * through the approval policy and authorize only while it is valid. A
 * revoked or expired letter stops every entry naming it.
 */

import { useCallback, useId, useMemo, useState } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import { toast } from 'sonner'
import { Download, FileSignature, Upload } from 'lucide-react'
import { Main } from '@/components/layout'
import { formatNumber } from '@/lib/app-locale'
import { ListCount } from '@/features/shared/components/list-title-row'
import { PageLead } from '@/features/shared/components/page-lead'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { useTranslation } from '@/context/i18n-provider'
import { SCOPE_SECTION_TABS } from '@/config/section-tabs'
import { ApiClientError } from '@/lib/api/error-handler'
import { Permission, useHasPermission } from '@/lib/permissions'
import {
  DataTable,
  EmptyState,
  ErrorState,
  FilePicker,
  GatedSectionTabs,
  PageHeader,
  PageStack,
} from '@/features/shared'
import {
  LETTER_PROBLEM_TEXT,
  LETTER_TYPES,
  daysLeft,
  downloadLetter,
  letterFormProblem,
  revokeLetter,
  uploadLetter,
  useLetters,
  type AuthorizationLetter,
} from '@/features/scope-letters'
import { FormDialog, FormField, FormRow, FormStack } from '@/features/shared/components/forms'
import { confirmName } from '@/lib/confirm-name'
import { formatDate } from '@/lib/app-locale'
import { EmptyCell } from '@/features/shared/components/empty-cell'

function errorText(err: unknown, fallback: string): string {
  return err instanceof ApiClientError ? err.message : fallback
}

/** In effect and ending within 30 days: the "Ends in" mark of the list. */
function expiresSoon(letter: AuthorizationLetter): boolean {
  return !letter.revoked_at && !!letter.in_effect && daysLeft(letter.valid_until) <= 30
}

function LetterStatus({ letter }: { letter: AuthorizationLetter }) {
  const { t } = useTranslation()
  if (letter.revoked_at) {
    return <Badge variant="secondary">{t('letters.status.revoked', 'Revoked')}</Badge>
  }
  if (!letter.in_effect) {
    const ended = daysLeft(letter.valid_until) <= 0
    return (
      <Badge variant="secondary">
        {ended
          ? t('letters.status.expired', 'Expired')
          : t('letters.status.notYet', 'Not yet valid')}
      </Badge>
    )
  }
  const left = daysLeft(letter.valid_until)
  return (
    <Badge variant={left <= 30 ? 'outline' : 'default'}>
      {left <= 30
        ? t('letters.status.endsSoon', 'Ends in {days} days', { days: left })
        : t('letters.status.inEffect', 'In effect')}
    </Badge>
  )
}

/**
 * The Letters add surface (a dialog, a bottom sheet on a phone): the signed
 * file and its facts, each under its label. Remounted per opening.
 */
function UploadLetterDialog({
  open,
  onOpenChange,
  onDone,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  onDone: () => void
}) {
  const { t } = useTranslation()
  const id = useId()
  const [file, setFile] = useState<File | null>(null)
  const [title, setTitle] = useState('')
  const [issuer, setIssuer] = useState('')
  const [reference, setReference] = useState('')
  const [validFrom, setValidFrom] = useState('')
  const [validUntil, setValidUntil] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const problem = useMemo(
    () => letterFormProblem({ file, title, validFrom, validUntil }),
    [file, title, validFrom, validUntil]
  )

  const submit = async () => {
    if (!file || problem) return
    setBusy(true)
    setError(null)
    try {
      await uploadLetter({ file, title: title.trim(), issuer, reference, validFrom, validUntil })
      toast.success(t('letters.uploaded', 'Letter uploaded'))
      onDone()
    } catch (err) {
      setError(errorText(err, t('letters.uploadFailed', 'The upload failed')))
    } finally {
      setBusy(false)
    }
  }

  const dirty = !!(file || title || issuer || reference || validFrom || validUntil)
  return (
    <FormDialog
      open={open}
      onOpenChange={onOpenChange}
      size="lg"
      title={t('letters.upload', 'Upload letter')}
      submitLabel={t('letters.upload', 'Upload letter')}
      onSubmit={() => void submit()}
      submitting={busy}
      canSubmit={!problem}
      reason={problem ? t(`letters.problem.${problem}`, LETTER_PROBLEM_TEXT[problem]) : undefined}
      error={error}
      dirty={dirty}
    >
      <FormStack>
        <FormField label={t('letters.form.file', 'Signed letter')} id={`${id}-file`}>
          {(control) => (
            <FilePicker
              id={control.id}
              file={file}
              accept={LETTER_TYPES.join(',')}
              onFile={setFile}
            />
          )}
        </FormField>
        <FormField label={t('letters.form.title', 'Title')}>
          <Input value={title} maxLength={200} onChange={(e) => setTitle(e.target.value)} />
        </FormField>
        <FormField label={t('letters.form.issuer', 'Issued by (who signed it)')} optional>
          <Input value={issuer} maxLength={200} onChange={(e) => setIssuer(e.target.value)} />
        </FormField>
        <FormRow>
          <FormField label={t('letters.form.from', 'Valid from')}>
            <Input type="date" value={validFrom} onChange={(e) => setValidFrom(e.target.value)} />
          </FormField>
          <FormField label={t('letters.form.until', 'Valid until')}>
            <Input type="date" value={validUntil} onChange={(e) => setValidUntil(e.target.value)} />
          </FormField>
        </FormRow>
        <FormField
          label={t('letters.form.referenceLabel', 'Reference (contract or engagement)')}
          optional
        >
          <Input value={reference} maxLength={200} onChange={(e) => setReference(e.target.value)} />
        </FormField>
      </FormStack>
    </FormDialog>
  )
}

export default function ScopeLettersPage() {
  const { t } = useTranslation()
  const canUpload = useHasPermission(Permission.ScopeWrite)
  const canRevoke = useHasPermission(Permission.ScopeApprove)
  const { data, error, isLoading, mutate } = useLetters()
  const [uploading, setUploading] = useState(false)
  const [busy, setBusy] = useState<string | null>(null)
  const [pendingRevoke, setPendingRevoke] = useState<AuthorizationLetter | null>(null)

  const revoke = async (l: AuthorizationLetter) => {
    setBusy(l.id)
    try {
      await revokeLetter(l.id)
      toast.success(t('letters.revoked', 'Letter revoked: entries naming it no longer authorize'))
      setPendingRevoke(null)
      await mutate()
    } catch (err) {
      toast.error(errorText(err, t('letters.revokeFailed', 'The letter could not be revoked')))
    } finally {
      setBusy(null)
    }
  }

  const download = useCallback(
    async (l: AuthorizationLetter) => {
      try {
        await downloadLetter(l)
      } catch (err) {
        toast.error(errorText(err, t('letters.downloadFailed', 'The download failed')))
      }
    },
    [t]
  )

  const columns = useMemo<ColumnDef<AuthorizationLetter>[]>(
    () => [
      {
        id: 'title',
        meta: { kind: 'name', label: t('letters.form.title', 'Title') },
        header: t('letters.form.title', 'Title'),
        cell: ({ row: { original: l } }) => (
          <span className="block min-w-0 font-medium">
            <span className="block truncate">{l.title}</span>
            {l.reference && (
              <span className="text-muted-foreground block truncate text-xs">{l.reference}</span>
            )}
          </span>
        ),
      },
      {
        id: 'issuer',
        meta: { kind: 'owner', label: t('letters.col.issuer', 'Issued by') },
        header: t('letters.col.issuer', 'Issued by'),
        cell: ({ row: { original: l } }) =>
          l.issuer ? <span className="block truncate text-sm">{l.issuer}</span> : <EmptyCell />,
      },
      {
        id: 'valid_from',
        meta: { kind: 'date', label: t('letters.col.validFrom', 'Valid from') },
        header: t('letters.col.validFrom', 'Valid from'),
        cell: ({ row: { original: l } }) => formatDate(l.valid_from),
      },
      {
        id: 'valid_until',
        meta: { kind: 'date', label: t('letters.col.validUntil', 'Valid until') },
        header: t('letters.col.validUntil', 'Valid until'),
        cell: ({ row: { original: l } }) => formatDate(l.valid_until),
      },
      {
        id: 'status',
        meta: { kind: 'status', label: t('letters.col.status', 'Status') },
        header: t('letters.col.status', 'Status'),
        cell: ({ row: { original: l } }) => <LetterStatus letter={l} />,
      },
      {
        id: 'sha',
        meta: { kind: 'id', label: t('letters.col.sha', 'SHA-256') },
        header: t('letters.col.sha', 'SHA-256'),
        cell: ({ row: { original: l } }) => (
          <span className="font-mono text-xs" title={l.file_sha256}>
            {l.file_sha256.slice(0, 12)}…
          </span>
        ),
      },
      {
        id: 'actions',
        // Download and a labelled Revoke: as wide as its controls.
        meta: { kind: 'decisions' },
        header: () => <span className="sr-only">{t('letters.col.actions', 'Actions')}</span>,
        cell: ({ row: { original: l } }) => (
          <span className="flex items-center justify-end whitespace-nowrap">
            <Button
              variant="ghost"
              size="icon-sm"
              onClick={() => download(l)}
              aria-label={t('letters.download', 'Download')}
            >
              <Download className="h-4 w-4" />
            </Button>
            {canRevoke && !l.revoked_at && (
              <Button
                variant="ghost"
                size="sm"
                // Set apart from Download so a tap meant for it cannot land here.
                className="ms-3 text-destructive"
                disabled={busy === l.id}
                onClick={() => setPendingRevoke(l)}
              >
                {t('letters.revoke', 'Revoke')}
              </Button>
            )}
          </span>
        ),
      },
    ],
    [t, canRevoke, busy, download]
  )

  return (
    <Main>
      <PageStack>
        <PageHeader title={t('scope.title', 'Scope')}>
          {canUpload && (
            <Button onClick={() => setUploading(true)}>
              <Upload className="h-4 w-4" />
              {t('letters.upload', 'Upload letter')}
            </Button>
          )}
        </PageHeader>
        <GatedSectionTabs tabs={SCOPE_SECTION_TABS} label={t('scope.sections', 'Scope sections')} />
        <PageLead
          title={t('letters.lead.title', 'Letters')}
          count={
            <ListCount
              failed={!!error && 'said-below'}
              total={data?.length ?? 0}
              loading={isLoading}
            />
          }
          state={
            data?.length && !error
              ? t('letters.lead.expireSoon', '{n} expire soon', {
                  n: formatNumber(data.filter(expiresSoon).length),
                })
              : undefined
          }
          help={t(
            'letters.description',
            'Signed letters that authorize testing systems your organization does not own. A letter authorizes nothing by itself: scope entries that name it need approval and stop when it expires or is revoked.'
          )}
        />

        <>
          {canUpload && (
            <UploadLetterDialog
              key={uploading ? 'open' : 'closed'}
              open={uploading}
              onOpenChange={setUploading}
              onDone={() => {
                setUploading(false)
                void mutate()
              }}
            />
          )}

          {error ? (
            <ErrorState
              title={t('letters.title', 'Letters of authorization')}
              error={error}
              onRetry={() => mutate()}
            />
          ) : !isLoading && (data ?? []).length === 0 ? (
            <EmptyState
              icon={FileSignature}
              title={t('letters.empty', 'No letters yet')}
              description={t(
                'letters.emptyHint',
                'Upload a signed letter of authorization, then add scope entries that name it.'
              )}
            />
          ) : (
            // The shared table: on a phone each letter is a card, never a
            // table that scrolls sideways.
            <DataTable
              columns={columns}
              data={data ?? []}
              getRowId={(l) => l.id}
              isLoading={isLoading}
              showSearch={false}
              showSelectionCount={false}
              showPagination={(data ?? []).length > 20}
              // The file hash stays one click away (Columns), not in every row.
              initialColumnVisibility={{ sha: false }}
            />
          )}
        </>
      </PageStack>
      <ConfirmDialog
        open={pendingRevoke !== null}
        onOpenChange={(open) => !open && setPendingRevoke(null)}
        destructive
        title={t('confirm.letter.revokeTitle', 'Revoke the letter "{name}"?', {
          name: pendingRevoke?.title ?? '',
        })}
        desc={[
          t(
            'confirm.letter.revokeDesc',
            'Scope entries that name this letter stop authorizing active scans at once. A revoked letter cannot be reinstated; upload a new letter instead.'
          ),
          pendingRevoke?.entry_count === undefined
            ? ''
            : t('confirm.letter.revokeCount', 'Scope entries that stop now: {n}', {
                n: formatNumber(pendingRevoke.entry_count),
              }),
        ]
          .filter(Boolean)
          .join(' ')}
        confirmText={t('confirm.letter.revokeButton', 'Revoke letter')}
        typeToConfirm={
          pendingRevoke ? confirmName(pendingRevoke.title, pendingRevoke.id) : undefined
        }
        isLoading={busy !== null}
        handleConfirm={() => (pendingRevoke ? revoke(pendingRevoke) : undefined)}
      />
    </Main>
  )
}
