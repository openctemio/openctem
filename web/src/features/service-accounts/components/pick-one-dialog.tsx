'use client'

import { useId, useState } from 'react'
import { Loader2 } from 'lucide-react'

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
import { DialogSubmitError } from '@/components/ui/dialog-submit-error'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { ErrorState } from '@/features/shared/components/error-state'
import { ListSearch } from '@/features/shared/components/list-search'
import { getErrorMessage } from '@/lib/api/error-handler'
import { cn } from '@/lib/utils'

export interface PickOneRow {
  key: string
  name: string
  facts?: string
}

export interface PickOneDialogProps {
  title: string
  /** Who gets it: the account's name. */
  subject: string
  searchPlaceholder: string
  search: string
  onSearch: (value: string) => void
  /** undefined while the rows load. */
  rows: PickOneRow[] | undefined
  error?: unknown
  onRetry: () => void
  /** What is not in the list, and why. */
  note: string
  /** More under the list, for example that it is only the first page. */
  more?: string
  /** Said when the add is refused without a sentence of the API. */
  failed: string
  onAdd: (key: string) => Promise<unknown>
  onClose: () => void
}

/** Search, choose one, add: the picker of a role or a team for an account. */
export function PickOneDialog({
  title,
  subject,
  searchPlaceholder,
  search,
  onSearch,
  rows,
  error,
  onRetry,
  note,
  more,
  failed,
  onAdd,
  onClose,
}: PickOneDialogProps) {
  const { t } = useTranslation()
  const uid = useId()
  const [chosen, setChosen] = useState('')
  const [busy, setBusy] = useState(false)
  const [refusal, setRefusal] = useState<string>()
  // What the search hides is not added by a press nobody can see the choice of.
  const picked = rows?.some((r) => r.key === chosen) ? chosen : ''

  const add = async () => {
    if (!picked || busy) return
    setBusy(true)
    setRefusal(undefined)
    try {
      await onAdd(picked)
      onClose()
    } catch (err) {
      setRefusal(getErrorMessage(err, failed))
      setBusy(false)
    }
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !busy && onClose()}>
      <DialogContent size="sm">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{subject}</DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-3">
          <ListSearch
            className="sm:max-w-none"
            value={search}
            onChange={onSearch}
            placeholder={searchPlaceholder}
          />
          {error && !rows ? (
            <ErrorState title={title} error={error} onRetry={onRetry} />
          ) : !rows ? (
            <div className="space-y-2" aria-busy="true">
              <Skeleton className="h-12 w-full" />
              <Skeleton className="h-12 w-full" />
            </div>
          ) : rows.length === 0 ? (
            <p role="status" className="rounded-lg border p-3 text-body text-muted-foreground">
              {search.trim()
                ? t('settings.serviceAccounts.pick.noMatch', 'Nothing matches your search')
                : t('settings.serviceAccounts.pick.nothing', 'Nothing to add')}
            </p>
          ) : (
            <RadioGroup
              aria-label={title}
              value={picked}
              onValueChange={(v) => {
                setChosen(v)
                setRefusal(undefined)
              }}
              disabled={busy}
              className="max-h-72 gap-0 divide-y overflow-y-auto rounded-lg border"
            >
              {rows.map((row) => {
                const id = `${uid}-${row.key}`
                return (
                  <label
                    key={row.key}
                    htmlFor={id}
                    className={cn(
                      'flex cursor-pointer items-start gap-3 px-3 py-2 hover:bg-muted/50',
                      picked === row.key && 'bg-muted'
                    )}
                  >
                    <RadioGroupItem value={row.key} id={id} className="mt-0.5" />
                    <span className="min-w-0 flex-1 [overflow-wrap:anywhere]">
                      <span className="block text-body font-medium">{row.name}</span>
                      {row.facts && (
                        <span className="block text-cap text-muted-foreground">{row.facts}</span>
                      )}
                    </span>
                  </label>
                )
              })}
            </RadioGroup>
          )}
          {more && <p className="text-cap text-muted-foreground">{more}</p>}
          <p className="text-cap text-muted-foreground">{note}</p>
        </DialogBody>
        <DialogSubmitError message={refusal} />
        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose} disabled={busy}>
            {t('common.cancel', 'Cancel')}
          </Button>
          <Button type="button" onClick={() => void add()} disabled={!picked || busy}>
            {busy && <Loader2 className="animate-spin" aria-hidden />}
            {t('common.add', 'Add')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
