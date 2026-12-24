'use client'

/**
 * Names a repository's default branch when nothing told the platform. The
 * real one may never have been scanned, so a name that is not in the list is
 * accepted too.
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
import { useTranslation } from '@/context/i18n-provider'
import { post, put } from '@/lib/api/client'
import { formatDate } from '@/lib/app-locale'
import { getErrorMessage } from '@/lib/api/error-handler'

/** Requests, forks and tags have results of their own; none is a branch. */
const NOT_A_BRANCH = /^(pull|merge-requests|fork)\/|^tag:/

interface NamedBranch {
  id: string
  name: string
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
 * when it was never scanned while another branch was. One click, no guess:
 * without either fact it shows nothing.
 */
export function DefaultBranchNotice({
  repositoryId,
  defaultBranch,
  hostDefaultBranch,
  branches,
  canChange,
  onDone,
}: {
  repositoryId: string
  defaultBranch?: string
  hostDefaultBranch?: string
  branches: (NamedBranch & { last_scanned_at?: string })[]
  canChange: boolean
  onDone: () => void
}) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  if (!defaultBranch) return null

  const current = branches.find((b) => b.name === defaultBranch)
  const scanned = branches
    .filter((b) => b.name !== defaultBranch && b.last_scanned_at && !NOT_A_BRANCH.test(b.name))
    .sort((a, b) => Date.parse(b.last_scanned_at!) - Date.parse(a.last_scanned_at!))[0]
  const byHost = hostDefaultBranch && hostDefaultBranch !== defaultBranch
  const neverScanned = branches.length > 0 && !current?.last_scanned_at && scanned
  const target = byHost ? hostDefaultBranch : neverScanned ? scanned.name : undefined
  if (!target) return null

  const change = async () => {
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

export function SetDefaultBranchDialog({
  open,
  onOpenChange,
  repositoryId,
  branches,
  onDone,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  repositoryId: string
  branches: NamedBranch[]
  onDone: () => void
}) {
  const { t } = useTranslation()
  const id = useId()
  const known = branches.filter((b) => !NOT_A_BRANCH.test(b.name))
  const [typed, setTyped] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const value = typed ?? (known.length === 1 ? known[0].name : '')
  const name = value.trim()

  const submit = async () => {
    setBusy(true)
    try {
      await setDefaultBranch(repositoryId, known, name)
      toast.success(
        t('assets.repository.defaultBranch.saved', '{name} is the default branch', { name })
      )
      onOpenChange(false)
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
    <Dialog open={open} onOpenChange={(o) => !busy && onOpenChange(o)}>
      <DialogContent size="sm">
        <DialogHeader>
          <DialogTitle>
            {t('assets.repository.defaultBranch.set', 'Set default branch')}
          </DialogTitle>
          <DialogDescription>
            {t(
              'assets.repository.defaultBranch.hint',
              'CI results of other branches are compared with it.'
            )}
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          <form
            id={`${id}-form`}
            className="space-y-2"
            onSubmit={(e) => {
              e.preventDefault()
              if (name && !busy) void submit()
            }}
          >
            <Label htmlFor={`${id}-name`}>
              {t('assets.repository.branches.col.branch', 'Branch')}
            </Label>
            <Input
              id={`${id}-name`}
              list={`${id}-known`}
              value={value}
              maxLength={255}
              autoComplete="off"
              onChange={(e) => setTyped(e.target.value)}
            />
            <datalist id={`${id}-known`}>
              {known.map((b) => (
                <option key={b.id} value={b.name} />
              ))}
            </datalist>
          </form>
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={busy}>
            {t('common.cancel', 'Cancel')}
          </Button>
          <Button type="submit" form={`${id}-form`} disabled={busy || !name}>
            {t('assets.repository.defaultBranch.save', 'Set')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
