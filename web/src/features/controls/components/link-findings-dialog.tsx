'use client'

import { useEffect, useState } from 'react'
import { toast } from 'sonner'
import { Link2, Loader2, Search } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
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
import { Skeleton } from '@/components/ui/skeleton'
import { post } from '@/lib/api/client'
import { getErrorMessage } from '@/lib/api/error-handler'
import { useTranslation } from '@/context/i18n-provider'
import { useSearchQuery } from '@/hooks/use-search-query'
import { useFindingsApi } from '@/features/findings/api/use-findings-api'

/** The API takes at most 500 ids a call. */
export const MAX_LINKED_FINDINGS = 500

interface LinkFindingsDialogProps {
  /** The control to link findings to. `null` means the dialog is closed. */
  control: { id: string; name: string } | null
  onOpenChange: (open: boolean) => void
  onLinked?: () => void
}

/**
 * Pick findings and link them to a compensating control
 * (POST /compensating-controls/{id}/findings). The API checks that every
 * finding is inside the caller's data scope and answers 404 otherwise.
 */
export function LinkFindingsDialog({ control, onOpenChange, onLinked }: LinkFindingsDialogProps) {
  const { t } = useTranslation()
  const open = !!control
  const [search, setSearch] = useState('')
  const term = useSearchQuery(search).term
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [busy, setBusy] = useState(false)

  const { data, isLoading } = useFindingsApi(
    { search: term, per_page: 50, exclude_statuses: ['resolved', 'false_positive'] },
    { enabled: open }
  )
  const findings = data?.data ?? []

  useEffect(() => {
    setSelected(new Set())
    setSearch('')
  }, [open, control?.id])

  const toggle = (id: string) =>
    setSelected((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else if (next.size < MAX_LINKED_FINDINGS) next.add(id)
      return next
    })

  const submit = async () => {
    if (!control || selected.size === 0) return
    setBusy(true)
    try {
      // 204: not throwing is the success signal.
      await post(`/api/v1/compensating-controls/${control.id}/findings`, {
        finding_ids: Array.from(selected),
      })
      toast.success(
        t('validation.controls.linkFindings.done', '{count} findings linked to {name}', {
          count: selected.size,
          name: control.name,
        })
      )
      onLinked?.()
      onOpenChange(false)
    } catch (error) {
      toast.error(
        getErrorMessage(
          error,
          t('validation.controls.linkFindings.failed', 'Could not link the findings')
        )
      )
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={(next) => !busy && onOpenChange(next)}>
      <DialogContent className="grid-cols-[minmax(0,1fr)]">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Link2 className="h-5 w-5" />
            {t('validation.controls.linkFindings.title', 'Link findings')}
          </DialogTitle>
          <DialogDescription>
            {t(
              'validation.controls.linkFindings.description',
              'Pick the open findings that {name} already covers.',
              { name: control?.name ?? '' }
            )}
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div className="min-w-0 space-y-4 py-2">
            <div className="relative">
              <Search className="absolute start-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                placeholder={t('validation.controls.linkFindings.search', 'Search findings...')}
                aria-label={t('validation.controls.linkFindings.searchAria', 'Search findings')}
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                className="ps-9"
              />
            </div>
            <div className="h-[300px] overflow-y-auto rounded-md border">
              {isLoading ? (
                <div className="space-y-2 p-2">
                  {Array.from({ length: 6 }).map((_, i) => (
                    <Skeleton key={i} className="h-8 w-full" />
                  ))}
                </div>
              ) : findings.length === 0 ? (
                <p className="px-4 py-12 text-center text-sm text-muted-foreground">
                  {t('validation.controls.linkFindings.none', 'No open findings match')}
                </p>
              ) : (
                <ul className="space-y-1 p-2">
                  {findings.map((f) => {
                    const title = f.title || f.message
                    return (
                      <li key={f.id}>
                        <label className="flex cursor-pointer items-center gap-3 rounded-md p-2 hover:bg-muted/50">
                          <Checkbox
                            checked={selected.has(f.id)}
                            onCheckedChange={() => toggle(f.id)}
                            aria-label={title}
                          />
                          <span className="min-w-0 flex-1">
                            <span className="block truncate text-sm font-medium">{title}</span>
                            <span className="block truncate text-xs text-muted-foreground">
                              {f.asset?.name ?? ''}
                            </span>
                          </span>
                        </label>
                      </li>
                    )
                  })}
                </ul>
              )}
            </div>
            {selected.size > 0 && (
              <p className="text-sm text-muted-foreground">
                {t('validation.controls.linkFindings.selected', '{count} selected', {
                  count: selected.size,
                })}
              </p>
            )}
          </div>
        </DialogBody>
        <DialogFooter>
          <Button variant="ghost" onClick={() => onOpenChange(false)} disabled={busy}>
            {t('common.cancel', 'Cancel')}
          </Button>
          <Button onClick={submit} disabled={busy || selected.size === 0}>
            {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Link2 className="h-4 w-4" />}
            {t('validation.controls.linkFindings.submit', 'Link')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
