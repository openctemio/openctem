'use client'

import { useEffect, useState } from 'react'
import { ChevronDown, Loader2 } from 'lucide-react'
import { toast } from 'sonner'

import { Button } from '@/components/ui/button'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogForm,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import { useTranslation } from '@/context/i18n-provider'

import {
  createProxyPool,
  invalidateProxyPools,
  saveProxyEndpoints,
  updateProxyPool,
} from '../api/use-proxy-pools'
import { describeProxyError, isInvalidEndpointError, isReachConfirmError } from '../lib/errors'
import { hasNoProxyLines } from '../lib/endpoints-text'
import { maskPasteText } from '../lib/mask'
import { suggestsInternet } from '../lib/reach'
import type { ProxyPool, ProxyReach, ProxyStrategy, UpdateProxyPoolRequest } from '../types'
import { PasteListField } from './paste-list-field'
import { ReachField } from './reach-field'
import { FieldError, fieldErrorProps } from '@/features/shared/components/forms/field-error'

interface PoolDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  /** The pool to edit; null creates one. */
  pool: ProxyPool | null
  /**
   * The organization default pool. Its on/off switch lives on the page (it
   * asks first and shows which sensors it holds back), so the dialog edits
   * the name, list and strategy only, and a new default starts off.
   */
  asDefault?: boolean
}

/**
 * New pool / edit pool: name, description, enabled, the paste list, and
 * strategy under Advanced. The one editor for every pool, the organization
 * default included.
 */
export function PoolDialog({ open, onOpenChange, pool, asDefault = false }: PoolDialogProps) {
  const { t } = useTranslation()
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [enabled, setEnabled] = useState(true)
  const [strategy, setStrategy] = useState<ProxyStrategy>('sticky')
  const [reach, setReach] = useState<ProxyReach | null>(null)
  const [reachError, setReachError] = useState<string | null>(null)
  // The API asked again: the list adds a proxy that may be outside.
  const [askAgain, setAskAgain] = useState(false)
  const [text, setText] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [listError, setListError] = useState<string | null>(null)
  const defaultName = t('proxyPools.default.name', 'Organization default')

  useEffect(() => {
    if (!open) return
    setName(pool?.name ?? (asDefault ? defaultName : ''))
    setDescription(pool?.description ?? '')
    setEnabled(pool?.enabled ?? true)
    setStrategy(pool?.strategy ?? 'sticky')
    setText(maskPasteText(pool?.endpoints_text ?? ''))
    setReach(!asDefault && pool?.carries_confirmed ? pool.carries : null)
    setReachError(null)
    setAskAgain(false)
    setError(null)
    setListError(null)
  }, [open, pool, asDefault, defaultName])

  // The API refuses an enabled pool without a proxy: scans would fail closed.
  // The default pool's state is set on the page, so its stored state counts.
  const willBeEnabled = asDefault ? (pool?.enabled ?? false) : enabled
  const needsProxy = willBeEnabled && hasNoProxyLines(text)

  const [nameError, setNameError] = useState<string | null>(null)

  // Save stays pressable; pressing it without a proxy marks the list and says
  // what is missing there, instead of a button disabled with no reason.
  const needsProxyText = asDefault
    ? t(
        'proxyPools.dialog.defaultNeedsProxy',
        'Turn proxies off on the page before removing every proxy: scans fail closed when the pool has none.'
      )
    : t(
        'proxyPools.dialog.needsProxy',
        'Add at least one proxy before enabling the pool: scans fail closed when it has none.'
      )

  async function submit() {
    // Every missing field is marked on the first press, and the focus goes
    // to the first one from the top (the name, then the list).
    const needsName = name.trim() === ''
    // A new pool says where it leads. One from before the question keeps
    // working without an answer, so another change to it is not held up.
    const needsReach = !reach && (askAgain || (!asDefault && !pool))
    // Sent only when answered here: sending it records who said so.
    const answer =
      pool && reach && (askAgain || reach !== pool.carries || !pool.carries_confirmed)
        ? reach
        : null
    if (needsName) setNameError(t('proxyPools.error.name'))
    if (needsReach) setReachError(t('proxyPools.reach.required', 'Choose where this proxy leads'))
    if (needsProxy) setListError(needsProxyText)
    if (needsName) {
      document.getElementById('pool-name')?.focus()
      return
    }
    if (needsReach) {
      document.querySelector<HTMLElement>('[data-testid="reach-field"] [role="radio"]')?.focus()
      return
    }
    if (needsProxy) {
      document.querySelector<HTMLTextAreaElement>('[data-testid="proxy-paste-list"]')?.focus()
      return
    }
    setSaving(true)
    setError(null)
    try {
      if (!pool) {
        await createProxyPool({
          name: name.trim(),
          description: description.trim(),
          strategy,
          enabled: asDefault ? false : enabled,
          ...(asDefault ? { is_default: true } : reach ? { carries: reach } : {}),
          endpoints_text: text,
        })
      } else {
        const changeList = text !== maskPasteText(pool.endpoints_text)
        // Only what changed here: another person may have changed the rest
        // while the dialog was open.
        const fields: UpdateProxyPoolRequest = {
          ...(name.trim() !== pool.name ? { name: name.trim() } : {}),
          ...(description.trim() !== pool.description ? { description: description.trim() } : {}),
          ...(strategy !== pool.strategy ? { strategy } : {}),
          ...(!asDefault && enabled !== pool.enabled ? { enabled } : {}),
          // With a changed list the answer goes with the list.
          ...(answer && !changeList ? { carries: answer } : {}),
        }
        const saveList = () =>
          answer ? saveProxyEndpoints(pool.id, text, answer) : saveProxyEndpoints(pool.id, text)
        if (pool.enabled && !willBeEnabled) {
          // Turn the pool off before emptying its list: the API refuses an
          // enabled pool without a proxy.
          await updateProxyPool(pool.id, fields)
          if (changeList) await saveList()
        } else {
          // The list first: it is the request most likely to be rejected.
          if (changeList) await saveList()
          if (Object.keys(fields).length > 0) await updateProxyPool(pool.id, fields)
        }
      }
      await invalidateProxyPools()
      toast.success(t('proxyPools.toast.poolSaved', 'Pool saved'))
      onOpenChange(false)
    } catch (e) {
      if (isReachConfirmError(e)) {
        setAskAgain(true)
        setReach(null)
        setReachError(
          t('proxyPools.reach.again', 'You added a proxy that may be outside. Choose again.')
        )
        return
      }
      const msg = describeProxyError(
        e,
        t,
        t('proxyPools.toast.saveFailed', 'Could not save the proxies')
      )
      if (isInvalidEndpointError(e)) setError(msg)
      else toast.error(msg)
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={(o) => !saving && onOpenChange(o)}>
      <DialogContent size="lg">
        <DialogHeader>
          <DialogTitle>
            {asDefault
              ? t('proxyPools.dialog.defaultTitle', 'Default pool proxies')
              : pool
                ? t('proxyPools.dialog.editTitle', 'Edit pool')
                : t('proxyPools.dialog.newTitle', 'New pool')}
          </DialogTitle>
          <DialogDescription>
            {asDefault
              ? t(
                  'proxyPools.dialog.defaultDescription',
                  'The proxies your own sensors use for public targets. Turn proxies on or off on the page.'
                )
              : t(
                  'proxyPools.dialog.description',
                  'A list of proxies that you choose for a sensor on its page.'
                )}
          </DialogDescription>
        </DialogHeader>
        <DialogForm
          onSubmit={(e) => {
            e.preventDefault()
            void submit()
          }}
        >
          <DialogBody className="space-y-4">
            <div className="space-y-1.5">
              <Label htmlFor="pool-name">{t('proxyPools.field.name', 'Name')}</Label>
              <Input
                id="pool-name"
                value={name}
                maxLength={100}
                onChange={(e) => {
                  setName(e.target.value)
                  setNameError(null)
                }}
                disabled={saving}
                {...fieldErrorProps('pool-name', nameError).control}
              />
              <FieldError {...fieldErrorProps('pool-name', nameError).message} />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="pool-description">
                {t('proxyPools.field.description', 'Description')}
              </Label>
              <Textarea
                id="pool-description"
                value={description}
                rows={2}
                onChange={(e) => setDescription(e.target.value)}
                disabled={saving}
              />
            </div>
            {!asDefault && (
              <div className="flex items-center gap-3">
                <Switch
                  id="pool-enabled"
                  checked={enabled}
                  onCheckedChange={setEnabled}
                  disabled={saving}
                />
                <Label htmlFor="pool-enabled">{t('proxyPools.field.enabled', 'Enabled')}</Label>
              </div>
            )}
            {(!asDefault || askAgain) && (
              <ReachField
                value={reach}
                onChange={(v) => {
                  setReach(v)
                  setReachError(null)
                }}
                error={reachError}
                suggestInternet={suggestsInternet(pool?.endpoints ?? [])}
                disabled={saving}
              />
            )}
            {needsProxy && !listError && (
              <p className="text-sm text-muted-foreground" data-testid="pool-needs-proxy">
                {needsProxyText}
              </p>
            )}
            <PasteListField
              value={text}
              onChange={(v) => {
                setText(v)
                setListError(null)
              }}
              error={error ?? (needsProxy ? listError : null)}
            />
            <Collapsible>
              <CollapsibleTrigger asChild>
                <Button type="button" variant="ghost" size="sm" className="-ms-2">
                  <ChevronDown className="size-4" aria-hidden />
                  {t('proxyPools.advanced', 'Advanced')}
                </Button>
              </CollapsibleTrigger>
              <CollapsibleContent className="space-y-1.5 pt-2">
                <Label htmlFor="pool-strategy">{t('proxyPools.field.strategy', 'Strategy')}</Label>
                <Select
                  value={strategy}
                  onValueChange={(v) => setStrategy(v as ProxyStrategy)}
                  disabled={saving}
                >
                  <SelectTrigger id="pool-strategy" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="sticky">
                      {t(
                        'proxyPools.strategy.sticky',
                        'Sticky: spread by health, keep a target on one proxy'
                      )}
                    </SelectItem>
                    <SelectItem value="priority">
                      {t(
                        'proxyPools.strategy.priority',
                        'Priority: use the first healthy proxy in list order'
                      )}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </CollapsibleContent>
            </Collapsible>
          </DialogBody>
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => onOpenChange(false)}
              disabled={saving}
            >
              {t('common.cancel', 'Cancel')}
            </Button>
            <Button type="submit" disabled={saving}>
              {saving && <Loader2 className="size-4 animate-spin" aria-hidden />}
              {t('proxyPools.save', 'Save')}
            </Button>
          </DialogFooter>
        </DialogForm>
      </DialogContent>
    </Dialog>
  )
}
