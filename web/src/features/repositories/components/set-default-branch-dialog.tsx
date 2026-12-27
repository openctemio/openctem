'use client'

/**
 * Names a repository's default branch: when nothing told the platform, when
 * what it was told is wrong, or because it changed. The real one may never
 * have been scanned, so a name that is not in the list is accepted too.
 */

import { useId, useRef, useState } from 'react'
import { toast } from 'sonner'
import { useSWRConfig } from 'swr'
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
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { post, put } from '@/lib/api/client'
import { formatDate } from '@/lib/app-locale'
import { BreakText } from '@/features/shared/components/break-text'
import {
  FieldError,
  fieldErrorProps,
  focusFirstInvalid,
} from '@/features/shared/components/forms/field-error'
import { getErrorMessage } from '@/lib/api/error-handler'
import { findBranch, useRepositoryBranchPage } from '../hooks/use-repositories'
import type { Branch } from '../types/repository.types'

/**
 * The scanned branches that can be the default, the last scanned one first.
 * The server picks them: the page lists only the first branches.
 */
const SCANNED = { can_be_default: 'true', sort: '-last_scanned_at', per_page: '20' }

/**
 * The default branch as the server knows it and the scanned others. `current`
 * is undefined while it is not known, null when no such branch is recorded.
 * The others are asked for only when `current` was never scanned, or `always`.
 */
function useDefaultBranchFacts(repositoryId: string, name?: string, always = false) {
  const own = useRepositoryBranchPage(
    repositoryId,
    { exact_name: name ?? '', per_page: '1' },
    !!name
  )
  const current = own.data ? (own.data.branches.find((b) => b.name === name) ?? null) : undefined
  const others = useRepositoryBranchPage(
    repositoryId,
    SCANNED,
    always || (current !== undefined && !current?.lastScannedAt)
  )
  return {
    current,
    scanned: others.data?.branches.filter((b) => b.lastScannedAt && b.name !== name),
    failed: !!others.error,
  }
}

/** Makes the branch the default; a name the repository does not have is added. */
function useSetDefaultBranch(repositoryId: string) {
  const { mutate } = useSWRConfig()
  const url = `/api/v1/repositories/${encodeURIComponent(repositoryId)}/branches`
  return async (name: string, existing?: Branch) => {
    if (existing) await put(`${url}/${encodeURIComponent(existing.id)}/default`, {})
    else await post(url, { name, type: 'other', is_default: true })
    // Every list of the repository's branches is read again.
    void mutate((key) => typeof key === 'string' && key.startsWith(`${url}?`))
  }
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
  canChange,
  onAsk,
  onDone,
}: {
  repositoryId: string
  defaultBranch?: string
  hostDefaultBranch?: string
  canChange: boolean
  /** Opens the dialog for a branch that was never scanned. */
  onAsk: (name: string) => void
  onDone: () => void
}) {
  const { t } = useTranslation()
  const { current, scanned: others } = useDefaultBranchFacts(repositoryId, defaultBranch)
  const setDefaultBranch = useSetDefaultBranch(repositoryId)
  const [busy, setBusy] = useState(false)
  if (!defaultBranch) return null

  const scanned = others?.[0]
  const byHost = hostDefaultBranch && hostDefaultBranch !== defaultBranch
  // Said only when the server answered: a branch that is not known yet, or
  // could not be read, is not "never scanned".
  const neverScanned = current !== undefined && !current?.lastScannedAt
  const target = byHost ? hostDefaultBranch : neverScanned ? scanned?.name : undefined
  if (!target) return null

  const change = async () => {
    setBusy(true)
    try {
      let branch
      try {
        branch = await findBranch(repositoryId, target)
      } catch {
        toast.error(notChecked(t, target))
        return
      }
      if (!branch?.lastScannedAt) {
        onAsk(target)
        return
      }
      await setDefaultBranch(target, branch)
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
    <div className="mb-6 flex flex-wrap items-center gap-2 text-sm">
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
              { name: defaultBranch, other: target, date: formatDate(scanned!.lastScannedAt!) }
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

const notChecked = (t: ReturnType<typeof useTranslation>['t'], name: string) =>
  t(
    'assets.repository.defaultBranch.notChecked',
    'Could not check whether {name} was scanned. Try again.',
    { name }
  )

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
  initialName,
  onDone,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  repositoryId: string
  defaultBranch?: string
  /** The branch the dialog was opened for. */
  initialName?: string
  onDone: () => void
}) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  return (
    // Nothing closes it while the change is on its way.
    <Dialog open={open} onOpenChange={(o) => !busy && onOpenChange(o)}>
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
          initialName={initialName}
          busy={busy}
          setBusy={setBusy}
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
  initialName,
  busy,
  setBusy,
  onClose,
  onDone,
}: {
  repositoryId: string
  defaultBranch?: string
  initialName?: string
  busy: boolean
  setBusy: (busy: boolean) => void
  onClose: () => void
  onDone: () => void
}) {
  const { t } = useTranslation()
  const id = useId()
  const { current, scanned, failed } = useDefaultBranchFacts(repositoryId, defaultBranch, true)
  const setDefaultBranch = useSetDefaultBranch(repositoryId)
  // Until a person chooses: the branch the dialog was opened for, else the
  // last scanned one, once the scanned ones are read.
  const [chosen, setChosen] = useState<string>()
  const offered = scanned ?? []
  const first = initialName ?? offered[0]?.name
  const choice = chosen ?? (first && offered.some((b) => b.name === first) ? first : OTHER)
  const [typed, setTyped] = useState(initialName ?? '')
  const [asked, setAsked] = useState(false)
  const [unchecked, setUnchecked] = useState(false)
  const [wrong, setWrong] = useState<string>()
  const wrongField = fieldErrorProps(`${id}-name`, wrong)
  const form = useRef<HTMLFormElement>(null)
  const loading = !scanned && !failed
  const name = choice === OTHER ? typed.trim() : choice
  // The branch whose new findings stop counting until the new one is scanned.
  const lastScanned = current?.lastScannedAt ? current : offered[0]

  const forget = () => {
    setAsked(false)
    setUnchecked(false)
    setWrong(undefined)
  }

  const submit = async () => {
    setBusy(true)
    setUnchecked(false)
    try {
      let branch = offered.find((b) => b.name === name)
      if (!branch) {
        try {
          branch = await findBranch(repositoryId, name)
        } catch {
          setAsked(false)
          setUnchecked(true)
          return
        }
      }
      if (!branch?.lastScannedAt && !asked) {
        setAsked(true)
        return
      }
      await setDefaultBranch(name, branch)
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
          ref={form}
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            if (busy || loading) return
            if (name && name !== defaultBranch) return void submit()
            setWrong(
              name
                ? t(
                    'assets.repository.defaultBranch.already',
                    '{name} is already the default branch.',
                    { name }
                  )
                : t('assets.repository.defaultBranch.nameMissing', 'Enter the name of the branch.')
            )
            focusFirstInvalid(form.current)
          }}
        >
          {loading && <Skeleton className="h-24 w-full" />}
          {failed && (
            <p className="text-sm text-muted-foreground">
              {t(
                'assets.repository.defaultBranch.notLoaded',
                'Could not load the scanned branches.'
              )}
            </p>
          )}
          {offered.length > 0 && (
            <RadioGroup
              value={choice}
              onValueChange={(v) => {
                setChosen(v)
                forget()
              }}
              disabled={busy}
              aria-label={t('assets.repository.branches.col.branch', 'Branch')}
              className="max-h-60 overflow-y-auto"
            >
              {offered.map((b) => (
                <Label key={b.id} className="flex items-start gap-2 font-normal">
                  <RadioGroupItem value={b.name} className="mt-0.5" />
                  <span className="min-w-0">
                    <span className="block [overflow-wrap:anywhere]">
                      <BreakText>{b.name}</BreakText>
                    </span>
                    <span className="block text-xs text-muted-foreground">
                      {t('assets.repository.defaultBranch.lastScan', 'Last scan {date}', {
                        date: formatDate(b.lastScannedAt!),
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
          {!loading && choice === OTHER && (
            <div className="space-y-2">
              <Label htmlFor={`${id}-name`}>
                {t('assets.repository.defaultBranch.name', 'Branch name')}
              </Label>
              <Input
                id={`${id}-name`}
                value={typed}
                maxLength={255}
                autoComplete="off"
                onChange={(e) => {
                  setTyped(e.target.value)
                  forget()
                }}
                disabled={busy}
                {...wrongField.control}
              />
            </div>
          )}
          <FieldError {...wrongField.message} />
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
                  '{other} was last scanned on {date}. New findings on {other} do not count as findings of the default branch until {name} is scanned.',
                  { other: lastScanned.name, date: formatDate(lastScanned.lastScannedAt!), name }
                )}
            </p>
          )}
          {unchecked && (
            <p role="alert" className="text-sm">
              {notChecked(t, name)}
            </p>
          )}
        </form>
      </DialogBody>
      <DialogFooter>
        <Button variant="outline" onClick={onClose} disabled={busy}>
          {t('common.cancel', 'Cancel')}
        </Button>
        <Button type="submit" form={`${id}-form`} disabled={busy || loading}>
          {asked
            ? t('assets.repository.defaultBranch.saveAnyway', 'Set anyway')
            : t('assets.repository.defaultBranch.save', 'Set')}
        </Button>
      </DialogFooter>
    </>
  )
}
