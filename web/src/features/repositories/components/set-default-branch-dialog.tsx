'use client'

/**
 * Names a repository's default branch: when nothing told the platform, when
 * what it was told is wrong, or because it changed. The real one may never
 * have been scanned, so a name that is not in the list is accepted too.
 */

import { useId, useState } from 'react'
import { toast } from 'sonner'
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
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { useTranslation } from '@/context/i18n-provider'
import { post, put } from '@/lib/api/client'
import { formatDate } from '@/lib/app-locale'
import { BreakText } from '@/features/shared/components/break-text'
import { getErrorMessage } from '@/lib/api/error-handler'

/** Requests, forks and tags have results of their own; none is a branch. */
const NOT_A_BRANCH = /^(pull|merge-requests|fork)\/|^tag:/

interface NamedBranch {
  id: string
  name: string
  last_scanned_at?: string
}

/** Makes the branch the default; one that is not in the list is added. */
export async function setDefaultBranch(
  repositoryId: string,
  branches: NamedBranch[],
  name: string
): Promise<void> {
  const url = `/api/v1/repositories/${encodeURIComponent(repositoryId)}/branches`
  const existing = branches.find((b) => b.name === name)
  if (existing) await put(`${url}/${encodeURIComponent(existing.id)}/default`, {})
  else await post(url, { name, type: 'other', is_default: true })
}

/**
 * Asks to change the default branch when the code host names another one, or
 * when it was never scanned while another branch was. One click for a scanned
 * branch, the dialog for another one; without either fact it shows nothing.
 */
export function DefaultBranchNotice({
  repositoryId,
  defaultBranch,
  hostDefaultBranch,
  branches,
  canChange,
  onAsk,
  onDone,
}: {
  repositoryId: string
  defaultBranch?: string
  hostDefaultBranch?: string
  branches: NamedBranch[]
  canChange: boolean
  /** Opens the dialog for a branch that was never scanned. */
  onAsk: (name: string) => void
  onDone: () => void
}) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  if (!defaultBranch) return null

  const current = branches.find((b) => b.name === defaultBranch)
  const scanned = scannedBranches(branches, defaultBranch)[0]
  const byHost = hostDefaultBranch && hostDefaultBranch !== defaultBranch
  const neverScanned = branches.length > 0 && !current?.last_scanned_at && scanned
  const target = byHost ? hostDefaultBranch : neverScanned ? scanned.name : undefined
  if (!target) return null

  const change = async () => {
    if (!branches.find((b) => b.name === target)?.last_scanned_at) {
      onAsk(target)
      return
    }
    setBusy(true)
    try {
      await setDefaultBranch(repositoryId, branches, target)
      toast.success(
        t('assets.repository.defaultBranch.saved', '{name} is the default branch', { name: target })
      )
      onDone()
    } catch (err) {
      toast.error(
        getErrorMessage(
          err,
          t('assets.repository.defaultBranch.failed', 'Could not set the default branch')
        )
      )
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="flex flex-wrap items-center gap-2 text-sm">
      <span>
        {byHost
          ? t(
              'assets.repository.defaultBranch.hostDiffers',
              'The code host says {host} is the default branch. Here it is {name}.',
              { host: target, name: defaultBranch }
            )
          : t(
              'assets.repository.defaultBranch.neverScanned',
              'The default branch {name} was never scanned. {other} was scanned on {date}.',
              { name: defaultBranch, other: target, date: formatDate(scanned!.last_scanned_at!) }
            )}{' '}
        {t(
          'assets.repository.defaultBranch.runOnce',
          'After you correct the default branch, run a pipeline on it once.'
        )}
      </span>
      {canChange && (
        <Button variant="outline" size="sm" onClick={() => void change()} disabled={busy}>
          {t('assets.repository.defaultBranch.use', 'Make {name} the default', { name: target })}
        </Button>
      )}
    </div>
  )
}

/** The scanned branches a person can choose, the last scanned one first. */
function scannedBranches<T extends NamedBranch>(branches: T[], current?: string): T[] {
  return branches
    .filter((b) => b.name !== current && b.last_scanned_at && !NOT_A_BRANCH.test(b.name))
    .sort((a, b) => Date.parse(b.last_scanned_at!) - Date.parse(a.last_scanned_at!))
}

const OTHER = '\u0000other'

/**
 * Names the default branch. Scanned branches come first, each with its last
 * scan; another name is possible, and one that was never scanned is asked
 * about once more in the same dialog.
 */
export function SetDefaultBranchDialog({
  open,
  onOpenChange,
  repositoryId,
  defaultBranch,
  branches,
  initialName,
  onDone,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  repositoryId: string
  defaultBranch?: string
  branches: NamedBranch[]
  /** The branch the dialog was opened for. */
  initialName?: string
  onDone: () => void
}) {
  const { t } = useTranslation()
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="sm">
        <DialogHeader>
          <DialogTitle>
            {t('assets.repository.defaultBranch.set', 'Set default branch')}
          </DialogTitle>
          <DialogDescription>
            {defaultBranch
              ? t(
                  'assets.repository.defaultBranch.effect',
                  'The branch you choose counts from now on. Findings only on {name} stay open. Run a pipeline on the new branch once.',
                  { name: defaultBranch }
                )
              : t(
                  'assets.repository.defaultBranch.hint',
                  'CI results of other branches are compared with it.'
                )}
          </DialogDescription>
        </DialogHeader>
        {/* Mounted with the dialog, so each opening starts afresh. */}
        <DefaultBranchForm
          repositoryId={repositoryId}
          defaultBranch={defaultBranch}
          branches={branches}
          initialName={initialName}
          onClose={() => onOpenChange(false)}
          onDone={onDone}
        />
      </DialogContent>
    </Dialog>
  )
}

function DefaultBranchForm({
  repositoryId,
  defaultBranch,
  branches,
  initialName,
  onClose,
  onDone,
}: {
  repositoryId: string
  defaultBranch?: string
  branches: NamedBranch[]
  initialName?: string
  onClose: () => void
  onDone: () => void
}) {
  const { t } = useTranslation()
  const id = useId()
  const known = branches.filter((b) => b.name !== defaultBranch && !NOT_A_BRANCH.test(b.name))
  const scanned = scannedBranches(branches, defaultBranch)
  const first = initialName ?? scanned[0]?.name
  const [choice, setChoice] = useState(
    first && scanned.some((b) => b.name === first) ? first : OTHER
  )
  const [typed, setTyped] = useState(choice === OTHER ? (initialName ?? '') : '')
  const [asked, setAsked] = useState(false)
  const [busy, setBusy] = useState(false)
  const name = choice === OTHER ? typed.trim() : choice
  const wasScanned = !!branches.find((b) => b.name === name)?.last_scanned_at
  // The branch whose new findings stop counting until the new one is scanned.
  const counted = scannedBranches(branches.filter((b) => b.name === defaultBranch))[0]
  const lastScanned = counted ?? scanned[0]

  const submit = async () => {
    if (!wasScanned && !asked) {
      setAsked(true)
      return
    }
    setBusy(true)
    try {
      await setDefaultBranch(repositoryId, branches, name)
      toast.success(
        t('assets.repository.defaultBranch.saved', '{name} is the default branch', { name })
      )
      onClose()
      onDone()
    } catch (err) {
      toast.error(
        getErrorMessage(
          err,
          t('assets.repository.defaultBranch.failed', 'Could not set the default branch')
        )
      )
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <DialogBody>
        <form
          id={`${id}-form`}
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            if (name && name !== defaultBranch && !busy) void submit()
          }}
        >
          {scanned.length > 0 && (
            <RadioGroup
              value={choice}
              onValueChange={(v) => {
                setChoice(v)
                setAsked(false)
              }}
              aria-label={t('assets.repository.branches.col.branch', 'Branch')}
              className="max-h-60 overflow-y-auto"
            >
              {scanned.map((b) => (
                <Label key={b.id} className="flex items-start gap-2 font-normal">
                  <RadioGroupItem value={b.name} className="mt-0.5" />
                  <span className="min-w-0">
                    <span className="block [overflow-wrap:anywhere]">
                      <BreakText>{b.name}</BreakText>
                    </span>
                    <span className="block text-xs text-muted-foreground">
                      {t('assets.repository.defaultBranch.lastScan', 'Last scan {date}', {
                        date: formatDate(b.last_scanned_at!),
                      })}
                    </span>
                  </span>
                </Label>
              ))}
              <Label className="flex items-center gap-2 font-normal">
                <RadioGroupItem value={OTHER} />
                {t('assets.repository.defaultBranch.other', 'Another branch')}
              </Label>
            </RadioGroup>
          )}
          {choice === OTHER && (
            <div className="space-y-2">
              <Label htmlFor={`${id}-name`}>
                {t('assets.repository.defaultBranch.name', 'Branch name')}
              </Label>
              <Input
                id={`${id}-name`}
                list={`${id}-known`}
                value={typed}
                maxLength={255}
                autoComplete="off"
                onChange={(e) => {
                  setTyped(e.target.value)
                  setAsked(false)
                }}
              />
              <datalist id={`${id}-known`}>
                {known.map((b) => (
                  <option key={b.id} value={b.name} />
                ))}
              </datalist>
            </div>
          )}
          {asked && (
            <p role="alert" className="text-sm">
              {t(
                'assets.repository.defaultBranch.notScannedYet',
                '{name} has not been scanned yet.',
                { name }
              )}{' '}
              {lastScanned &&
                t(
                  'assets.repository.defaultBranch.untilScanned',
                  '{other} was last scanned on {date}. New findings on it do not count as findings of the default branch until {name} is scanned.',
                  { other: lastScanned.name, date: formatDate(lastScanned.last_scanned_at!), name }
                )}
            </p>
          )}
        </form>
      </DialogBody>
      <DialogFooter>
        <Button variant="outline" onClick={onClose} disabled={busy}>
          {t('common.cancel', 'Cancel')}
        </Button>
        <Button
          type="submit"
          form={`${id}-form`}
          disabled={busy || !name || name === defaultBranch}
        >
          {asked
            ? t('assets.repository.defaultBranch.saveAnyway', 'Set anyway')
            : t('assets.repository.defaultBranch.save', 'Set')}
        </Button>
      </DialogFooter>
    </>
  )
}
