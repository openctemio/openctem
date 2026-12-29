'use client'

/**
 * Puts people and groups on the list of who can use AI: search, tick several
 * (a tick stays while the search changes), choose the role. With `recent` it
 * offers the people who used AI lately, none ticked.
 */
import { useId, useState } from 'react'
import { Loader2 } from 'lucide-react'
import { toast } from 'sonner'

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
import { DialogSubmitError } from '@/components/ui/dialog-submit-error'
import { OptionCards } from '@/components/ui/option-cards'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { EmptyState } from '@/features/shared/components/empty-state'
import { ErrorState } from '@/features/shared/components/error-state'
import { ListSearch } from '@/features/shared/components/list-search'
import { useSearchQuery } from '@/hooks/use-search-query'
import { getErrorMessage } from '@/lib/api/error-handler'
import { cn } from '@/lib/utils'
import {
  ACCESS_MAX,
  useAccessCandidates,
  useChangeAccess,
  useRecentAIUsers,
  type AccessEntry,
  type AIRole,
} from '../api/use-ai-access'
import { useWhoFacts, WhoIcon, whoName } from './access-who'
import { useModuleEnabled } from '@/features/integrations/api/use-tenant-modules'
import { AI_ROLES, changedWho, roleHint, roleLabel } from './role-text'

const keyOf = (e: Pick<AccessEntry, 'kind' | 'id'>) => `${e.kind}:${e.id}`

export function AddAccessDialog({
  open,
  onOpenChange,
  recent = false,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  recent?: boolean
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      {/* The content is made anew each time, so nothing chosen before is left. */}
      {open && <AddAccess recent={recent} onClose={() => onOpenChange(false)} />}
    </Dialog>
  )
}

function AddAccess({ recent, onClose }: { recent: boolean; onClose: () => void }) {
  const { t } = useTranslation()
  const facts = useWhoFacts()
  const change = useChangeAccess()
  const triage = useModuleEnabled('ai_triage')
  const roleId = useId()
  const [typed, setTyped] = useState('')
  const [chosen, setChosen] = useState<Map<string, AccessEntry>>(new Map())
  const [role, setRole] = useState<AIRole>('use')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()

  const { term } = useSearchQuery(typed)
  const all = useAccessCandidates(!recent, term)
  const lately = useRecentAIUsers(recent)
  const read = recent ? lately : all
  const wanted = term.toLowerCase()
  const shown: AccessEntry[] = recent
    ? (lately.data?.data ?? [])
        .filter((p) => `${p.name} ${p.email}`.toLowerCase().includes(wanted))
        .map((p) => ({ ...p, kind: 'person', role: 'none', active: true }))
    : (all.data?.data ?? [])
  const total = recent ? shown.length : (all.data?.total ?? 0)
  const free = shown.filter((e) => e.role === 'none')
  const allChosen = free.length > 0 && free.every((e) => chosen.has(keyOf(e)))
  const tooMany = chosen.size > ACCESS_MAX

  const tick = (entries: AccessEntry[], on: boolean) =>
    setChosen((before) => {
      const next = new Map(before)
      for (const e of entries) {
        if (on) next.set(keyOf(e), e)
        else next.delete(keyOf(e))
      }
      return next
    })

  const add = async () => {
    if (busy || chosen.size === 0 || tooMany) return
    setBusy(true)
    setError(undefined)
    try {
      const body = { role, entries: [...chosen.values()].map(({ kind, id }) => ({ kind, id })) }
      const n = await change(body)
      toast.success(t('aiAccess.added', '{who} added', { who: changedWho(t, body, n) }))
      onClose()
    } catch (err) {
      setError(getErrorMessage(err, t('aiAccess.changeFailed', 'Could not change who can use AI')))
      setBusy(false)
    }
  }

  return (
    <DialogContent size="md">
      <DialogHeader>
        <DialogTitle>
          {recent
            ? t('aiAccess.add.recentTitle', 'Used AI recently')
            : t('aiAccess.add.title', 'Add people or groups')}
        </DialogTitle>
        <DialogDescription className={recent ? undefined : 'sr-only'}>
          {recent
            ? t('aiAccess.add.recentHint', 'Choose who can use it again.')
            : t('aiAccess.add.hint', 'Choose who can use AI, and how far.')}
        </DialogDescription>
      </DialogHeader>
      <DialogBody className="space-y-4">
        <div className="space-y-2">
          <ListSearch
            className="sm:max-w-none"
            value={typed}
            onChange={setTyped}
            placeholder={
              recent
                ? t('aiAccess.searchPeople', 'Search people…')
                : t('aiAccess.search', 'Search people and groups…')
            }
          />
          <div className="flex min-h-7 items-center justify-between gap-2 text-cap text-muted-foreground">
            <span aria-live="polite">
              {chosen.size > 0
                ? t('aiAccess.add.chosen', '{count} chosen', { count: chosen.size })
                : t('aiAccess.add.found', '{count} found', { count: total })}
            </span>
            {free.length > 1 && (
              <Button variant="link" size="inline" onClick={() => tick(free, !allChosen)}>
                {allChosen
                  ? t('aiAccess.add.clear', 'Clear these')
                  : t('aiAccess.add.all', 'Choose these {count}', { count: free.length })}
              </Button>
            )}
          </div>
          <div
            role="group"
            aria-label={t('aiAccess.col.who', 'Person or group')}
            className="max-h-72 divide-y overflow-y-auto rounded-lg border"
          >
            {read.error && shown.length === 0 ? (
              <ErrorState
                title={t('aiAccess.col.who', 'Person or group')}
                error={read.error}
                onRetry={() => void read.mutate()}
              />
            ) : !read.data ? (
              <div className="space-y-2 p-3" aria-busy="true">
                <Skeleton className="h-9 w-full" />
                <Skeleton className="h-9 w-full" />
                <Skeleton className="h-9 w-full" />
              </div>
            ) : shown.length === 0 ? (
              <EmptyState
                card={false}
                title={t('aiAccess.add.none', 'Nobody found')}
                description={t('aiAccess.add.noneHint', 'Try another name.')}
              />
            ) : (
              shown.map((e) => {
                const has = e.role !== 'none'
                const id = `${roleId}-${keyOf(e)}`
                return (
                  <label
                    key={keyOf(e)}
                    htmlFor={id}
                    className={cn(
                      'flex min-h-13 items-center gap-3 px-3 py-2',
                      has ? 'cursor-default' : 'cursor-pointer hover:bg-muted/50'
                    )}
                  >
                    <Checkbox
                      id={id}
                      checked={chosen.has(keyOf(e))}
                      disabled={has || busy}
                      onCheckedChange={(v) => tick([e], v === true)}
                    />
                    <WhoIcon entry={e} />
                    <span className="min-w-0 flex-1 [overflow-wrap:anywhere]">
                      <span className="block text-body font-medium">{whoName(e)}</span>
                      <span className="block text-cap text-muted-foreground">{facts(e)}</span>
                    </span>
                    {has && (
                      <span className="shrink-0 text-cap text-muted-foreground">
                        {t('aiAccess.add.has', 'On the list')}
                      </span>
                    )}
                  </label>
                )
              })
            )}
          </div>
          {!recent && total > shown.length && shown.length > 0 && (
            <p className="text-cap text-muted-foreground">
              {t('aiAccess.add.more', 'The first {count} of {total}. Search to find others.', {
                count: shown.length,
                total,
              })}
            </p>
          )}
        </div>
        <div className="space-y-2">
          <p id={roleId} className="text-body font-medium">
            {t('aiAccess.col.role', 'AI role')}
          </p>
          <OptionCards
            value={role}
            onChange={setRole}
            labelledBy={roleId}
            options={AI_ROLES.map((r) => ({
              key: r,
              label: roleLabel(t, r),
              hint: roleHint(t, r, triage),
            }))}
          />
        </div>
        {[...chosen.values()].some((e) => e.directory) && (
          <p className="text-body text-muted-foreground">
            {t(
              'aiAccess.add.directory',
              'The company directory decides who is in a chosen group, and so who can use AI.'
            )}
          </p>
        )}
      </DialogBody>
      <DialogSubmitError
        message={
          tooMany
            ? t('aiAccess.add.tooMany', 'Choose at most {max} at once.', { max: ACCESS_MAX })
            : error
        }
      />
      <DialogFooter>
        <Button type="button" variant="outline" onClick={onClose} disabled={busy}>
          {t('common.cancel', 'Cancel')}
        </Button>
        <Button
          type="button"
          onClick={() => void add()}
          disabled={busy || chosen.size === 0 || tooMany}
        >
          {busy && <Loader2 className="animate-spin" aria-hidden />}
          {chosen.size > 0
            ? t('aiAccess.add.submitCount', 'Add {count}', { count: chosen.size })
            : t('aiAccess.add.submit', 'Add')}
        </Button>
      </DialogFooter>
    </DialogContent>
  )
}
