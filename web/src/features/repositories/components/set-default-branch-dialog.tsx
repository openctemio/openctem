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
import { getErrorMessage } from '@/lib/api/error-handler'

/** Requests, forks and tags have results of their own; none is a branch. */
const NOT_A_BRANCH = /^(pull|merge-requests|fork)\/|^tag:/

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
  branches: { id: string; name: string }[]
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
      const url = `/api/v1/repositories/${encodeURIComponent(repositoryId)}/branches`
      const existing = known.find((b) => b.name === name)
      if (existing) await put(`${url}/${encodeURIComponent(existing.id)}/default`, {})
      else await post(url, { name, type: 'other', is_default: true })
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
