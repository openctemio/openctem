'use client'

import { useEffect, useState } from 'react'
import { AlertTriangle } from 'lucide-react'
import { toast } from 'sonner'

import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Separator } from '@/components/ui/separator'
import { Switch } from '@/components/ui/switch'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { useTranslation } from '@/context/i18n-provider'
import { useProfileLabels } from '@/features/pentest/lib/use-pentest-labels'
import { SettingsSaveBar } from '@/features/shared/components/settings-save-bar'
import { CAMPAIGN_TLPS, type CampaignTLP } from '@/features/pentest/types'
import { getErrorMessage } from '@/lib/api/error-handler'

import { type McpPolicy, type McpPolicyUpdate, patchMcpPolicy } from '../api/connections'
import { coveringScope, useMcpLabels } from '../lib/use-mcp-labels'

interface McpPolicyCardProps {
  policy: McpPolicy
  canEdit: boolean
}

type PolicyDraft = Omit<McpPolicyUpdate, 'any_client' | 'client_hosts'>

/** The draft holds the explicit selection (the server's empty list = every scope). */
function draftOf(p: McpPolicy): PolicyDraft {
  return {
    enabled: p.enabled,
    scopes: effectiveScopes(p),
    api_keys_allowed: p.api_keys_allowed,
    refresh_days: p.refresh_days,
    require_dpop: p.require_dpop,
    device_flow_allowed: p.device_flow_allowed,
    max_tlp: p.max_tlp,
  }
}

/** How long connections last when no number of days is stored (0): the longest allowed. */
const MAX_DAYS = 90
const effectiveDays = (stored: number) => stored || MAX_DAYS

/** An empty scope list on the server means every scope, write scopes included. */
export function effectiveScopes(p: Pick<McpPolicy, 'scopes' | 'available_scopes'>): string[] {
  return p.scopes.length ? p.scopes : p.available_scopes.map((s) => s.scope)
}

/**
 * What AI assistants may do in the organization and within which limits
 * (RFC-062 §8): on or off, the access members may grant, connection lifetime,
 * proof of possession, API keys and the TLP ceiling. Which applications may
 * connect lives on the Applications tab. Saving needs a recent sign-in (the
 * shared client asks for it).
 */
export function McpPolicyCard({ policy, canEdit }: McpPolicyCardProps) {
  const { t } = useTranslation()
  const { tlpLabel } = useProfileLabels()
  const { scopeTitle, scopeLimits } = useMcpLabels()
  const [draft, setDraft] = useState<PolicyDraft>(() => draftOf(policy))
  const [saving, setSaving] = useState(false)
  const [confirming, setConfirming] = useState(false)

  useEffect(() => {
    setDraft(draftOf(policy))
  }, [policy])

  const readScopes = policy.available_scopes.filter((s) => !s.write)
  const writeScopes = policy.available_scopes.filter((s) => s.write)
  const selected = new Set(draft.scopes)
  // A box under a ticked wide right shows ticked and locked. Only what is shown:
  // the draft keeps the box's own state, so saving never adds a scope to the list.
  const coveredBy = (s: McpPolicy['available_scopes'][number]) => coveringScope(s, selected)
  const coveredHint = (scopes: McpPolicy['available_scopes'], id: string) => {
    const wide = scopes.map(coveredBy).find(Boolean)
    return (
      wide && (
        <p id={id} className="text-muted-foreground text-xs">
          {t(
            'mcp.policy.coveredHint',
            '“{scope}” already includes the locked choices; untick it to choose them one by one.',
            { scope: scopeTitle(wide) }
          )}
        </p>
      )
    )
  }
  const readCount = readScopes.filter((s) => selected.has(s.scope)).length
  const set = (patch: Partial<PolicyDraft>) => setDraft((d) => ({ ...d, ...patch }))
  const toggleScope = (scope: string, on: boolean) => {
    const next = new Set(selected)
    if (on) next.add(scope)
    else next.delete(scope)
    set({ scopes: Array.from(next).sort() })
  }

  // What this save lets AI assistants do that they could not before.
  const was = draftOf(policy)
  const wasScopes = new Set(was.scopes)
  const widened: string[] = []
  if (!was.enabled && draft.enabled)
    widened.push(
      t('confirm.mcpPolicy.enable', 'AI assistants can connect to this organization again.')
    )
  const newWrites = writeScopes.filter((s) => selected.has(s.scope) && !wasScopes.has(s.scope))
  if (newWrites.length > 0)
    widened.push(
      t('confirm.mcpPolicy.write', 'Assistants can write: {scopes}.', {
        scopes: newWrites.map((s) => scopeTitle(s.scope)).join(', '),
      })
    )
  if (!was.api_keys_allowed && draft.api_keys_allowed)
    widened.push(
      t('confirm.mcpPolicy.keys', 'API keys can use the MCP server, with no person in the loop.')
    )
  if (was.require_dpop && !draft.require_dpop)
    widened.push(
      t(
        'confirm.mcpPolicy.dpop',
        'Connections no longer need proof of possession, so a stolen token works anywhere.'
      )
    )
  if (!was.device_flow_allowed && draft.device_flow_allowed)
    widened.push(
      t(
        'confirm.mcpPolicy.deviceFlow',
        'Members can sign a terminal in with a code typed into their browser.'
      )
    )
  const days = effectiveDays(draft.refresh_days)
  const wasDays = effectiveDays(was.refresh_days)
  if (days > wasDays)
    widened.push(
      t('confirm.mcpPolicy.refresh', 'Connections last {days} days instead of {was}.', {
        days,
        was: wasDays,
      })
    )
  if (CAMPAIGN_TLPS.indexOf(draft.max_tlp) > CAMPAIGN_TLPS.indexOf(was.max_tlp))
    widened.push(
      t('confirm.mcpPolicy.tlp', 'Assistants can read content up to {tlp}.', {
        tlp: tlpLabel(draft.max_tlp),
      })
    )

  // What differs from the saved policy, named for the save bar.
  const changes: string[] = []
  if (draft.enabled !== was.enabled) changes.push(t('mcp.policy.enabled', 'AI assistants'))
  if ([...draft.scopes].sort().join() !== [...was.scopes].sort().join())
    changes.push(t('mcp.policy.capabilities', 'What assistants may do'))
  if (days !== wasDays)
    changes.push(t('mcp.policy.days', 'Connections last (days)'))
  if (draft.max_tlp !== was.max_tlp)
    changes.push(t('mcp.policy.maxTlp', 'Highest TLP sent to AI applications'))
  if (draft.require_dpop !== was.require_dpop)
    changes.push(t('mcp.policy.dpop', 'Require proof of possession (DPoP)'))
  if (draft.device_flow_allowed !== was.device_flow_allowed)
    changes.push(t('mcp.policy.deviceFlow', 'Terminal sign-in with a code'))
  if (draft.api_keys_allowed !== was.api_keys_allowed)
    changes.push(t('mcp.policy.apiKeys', 'API keys on the MCP server'))

  const save = async () => {
    setConfirming(false)
    setSaving(true)
    try {
      // Exactly every scope is stored as the empty list, so scopes added
      // later are included too; any narrower choice is stored as listed.
      const all = policy.available_scopes.map((s) => s.scope).sort()
      const chosen = [...draft.scopes].sort()
      const scopes = chosen.join() === all.join() ? [] : chosen
      await patchMcpPolicy(policy, { ...draft, scopes })
      toast.success(
        t('mcp.policy.saved', 'Policy saved. It applies to existing connections at once.')
      )
    } catch (err) {
      toast.error(getErrorMessage(err, t('mcp.policy.saveFailed', 'Could not save the policy')))
    } finally {
      setSaving(false)
    }
  }

  const disabled = !canEdit || saving

  return (
    <>
      <Card>
        <CardHeader>
          <CardTitle>{t('mcp.policy.title', 'Policy')}</CardTitle>
          <CardDescription>
            {t(
              'mcp.policy.description',
              'What AI assistants may do in this organization. Changes apply to existing connections at once.'
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-6">
          <section className="flex items-start justify-between gap-4">
            <div>
              <Label htmlFor="mcp-enabled" className="text-body">
                {t('mcp.policy.enabled', 'AI assistants')}
              </Label>
              <p className="text-muted-foreground text-sm">
                {t(
                  'mcp.policy.enabledHint',
                  'Off: no application or API key can use the MCP server, and existing connections stop working.'
                )}
              </p>
            </div>
            <Switch
              id="mcp-enabled"
              checked={draft.enabled}
              onCheckedChange={(v) => set({ enabled: v })}
              disabled={disabled}
            />
          </section>

          <Separator />

          <section aria-labelledby="mcp-capabilities" className="space-y-4">
            <div>
              <h3 id="mcp-capabilities" className="text-section">
                {t('mcp.policy.capabilities', 'What assistants may do')}
              </h3>
              <p className="text-muted-foreground text-sm">
                {t(
                  'mcp.policy.capabilitiesHint',
                  'The most a member can let an application do. It never gets more than the member can do themselves.'
                )}
              </p>
            </div>
            <fieldset className="space-y-2">
              <legend className="text-muted-foreground mb-1 text-xs font-medium">
                {t('mcp.policy.read', 'Read')}
              </legend>
              {coveredHint(readScopes, 'mcp-read-covered')}
              {readScopes.map((s) => (
                <label key={s.scope} className="flex items-start gap-2 text-sm">
                  <Checkbox
                    className="mt-0.5"
                    checked={selected.has(s.scope) || Boolean(coveredBy(s))}
                    onCheckedChange={(v) => toggleScope(s.scope, v === true)}
                    disabled={disabled || Boolean(coveredBy(s))}
                    aria-describedby={coveredBy(s) && 'mcp-read-covered'}
                  />
                  <span className="space-y-1">
                    <span className="block">{scopeTitle(s.scope, s.title)}</span>
                    {scopeLimits(s.scope).map((line) => (
                      <span key={line} className="text-muted-foreground block text-xs">
                        {line}
                      </span>
                    ))}
                  </span>
                </label>
              ))}
            </fieldset>
            {writeScopes.length > 0 && (
              <fieldset className="space-y-2">
                <legend className="text-muted-foreground mb-1 text-xs font-medium">
                  {t('mcp.policy.change', 'Change')}
                </legend>
                {coveredHint(writeScopes, 'mcp-write-covered')}
                {writeScopes.map((s) => (
                  <label key={s.scope} className="flex items-start gap-2 text-sm">
                    <Checkbox
                      className="mt-0.5"
                      checked={selected.has(s.scope) || Boolean(coveredBy(s))}
                      onCheckedChange={(v) => toggleScope(s.scope, v === true)}
                      disabled={disabled || Boolean(coveredBy(s))}
                      aria-describedby={coveredBy(s) && 'mcp-write-covered'}
                    />
                    <span className="space-y-1">
                      <span className="flex flex-wrap items-center gap-2">
                        {scopeTitle(s.scope, s.title)}
                        <Badge variant="outline" className="gap-1 text-xs">
                          <AlertTriangle className="h-3 w-3" aria-hidden />
                          {t('mcp.consent.changesData', 'Changes data')}
                        </Badge>
                      </span>
                      <span className="text-muted-foreground block text-xs">
                        {t(
                          'mcp.policy.writeHint',
                          "Each member allows it when connecting, and it never exceeds that member's own rights."
                        )}
                      </span>
                      {scopeLimits(s.scope).map((line) => (
                        <span key={line} className="text-muted-foreground block text-xs">
                          {line}
                        </span>
                      ))}
                    </span>
                  </label>
                ))}
              </fieldset>
            )}
            {readCount === 0 && (
              <p className="text-destructive text-xs" role="alert">
                {t('mcp.policy.needOneRead', 'Choose at least one thing assistants may read.')}
              </p>
            )}
          </section>

          <Separator />

          <section aria-labelledby="mcp-limits" className="space-y-5">
            <h3 id="mcp-limits" className="text-section">
              {t('mcp.policy.limits', 'Limits')}
            </h3>
            <div className="grid gap-5 sm:grid-cols-2">
              <div className="space-y-2">
                <Label htmlFor="mcp-days">{t('mcp.policy.days', 'Connections last (days)')}</Label>
                <Input
                  id="mcp-days"
                  type="number"
                  min={1}
                  max={MAX_DAYS}
                  className="w-32"
                  value={days}
                  onChange={(e) => set({ refresh_days: Number(e.target.value) || 0 })}
                  disabled={disabled}
                  aria-describedby="mcp-days-hint"
                />
                <p id="mcp-days-hint" className="text-muted-foreground text-xs">
                  {t(
                    'mcp.policy.daysHint',
                    'After this, the person approves the application again. 1 to 90.'
                  )}
                </p>
              </div>
              <div className="space-y-2">
                <Label htmlFor="mcp-max-tlp">
                  {t('mcp.policy.maxTlp', 'Highest TLP sent to AI applications')}
                </Label>
                <Select
                  value={draft.max_tlp}
                  onValueChange={(v) => set({ max_tlp: v as CampaignTLP })}
                  disabled={disabled}
                >
                  <SelectTrigger id="mcp-max-tlp" className="w-56" aria-describedby="mcp-tlp-hint">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {CAMPAIGN_TLPS.map((l) => (
                      <SelectItem key={l} value={l}>
                        {tlpLabel(l)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <p id="mcp-tlp-hint" className="text-muted-foreground text-xs">
                  {t(
                    'mcp.policy.maxTlpHint',
                    'Pentest campaigns above this level are never sent to AI applications. A campaign lead can also turn AI assistants off for one campaign.'
                  )}
                </p>
              </div>
            </div>

            <div className="flex items-start justify-between gap-4">
              <div>
                <Label htmlFor="mcp-dpop">
                  {t('mcp.policy.dpop', 'Require proof of possession (DPoP)')}
                </Label>
                <p className="text-muted-foreground text-sm">
                  {t(
                    'mcp.policy.dpopHint',
                    'Applications must sign every request with their own key, so a copied token is useless. Applications without DPoP support can no longer connect.'
                  )}
                </p>
                {draft.require_dpop && draft.api_keys_allowed && (
                  <p className="text-sm" data-testid="mcp-dpop-keys">
                    {t('mcp.policy.dpopKeys', 'API keys are not covered.')}{' '}
                    {!disabled && (
                      <Button
                        type="button"
                        variant="link"
                        size="inline"
                        onClick={() => set({ api_keys_allowed: false })}
                      >
                        {t('mcp.policy.dpopKeysOff', 'Turn off API keys')}
                      </Button>
                    )}
                  </p>
                )}
              </div>
              <Switch
                id="mcp-dpop"
                checked={draft.require_dpop}
                onCheckedChange={(v) => set({ require_dpop: v })}
                disabled={disabled}
              />
            </div>

            <div className="flex items-start justify-between gap-4">
              <div>
                <Label htmlFor="mcp-device-flow">
                  {t('mcp.policy.deviceFlow', 'Terminal sign-in with a code')}
                </Label>
                <p className="text-muted-foreground text-sm">
                  {t(
                    'mcp.policy.deviceFlowHint',
                    'For assistants running in an SSH session, a container or another machine: the terminal shows a code, the person types it into their browser and approves. Turning it off also ends the connections made this way.'
                  )}
                </p>
              </div>
              <Switch
                id="mcp-device-flow"
                checked={draft.device_flow_allowed}
                onCheckedChange={(v) => set({ device_flow_allowed: v })}
                disabled={disabled}
              />
            </div>

            <div className="flex items-start justify-between gap-4">
              <div>
                <Label htmlFor="mcp-keys">
                  {t('mcp.policy.apiKeys', 'API keys on the MCP server')}
                </Label>
                <p className="text-muted-foreground text-sm">
                  {t(
                    'mcp.policy.apiKeysHint',
                    'For scripts without a person; they still work on the REST API.'
                  )}
                </p>
              </div>
              <Switch
                id="mcp-keys"
                checked={draft.api_keys_allowed}
                onCheckedChange={(v) => set({ api_keys_allowed: v })}
                disabled={disabled}
              />
            </div>
          </section>
        </CardContent>
        <ConfirmDialog
          open={confirming}
          onOpenChange={setConfirming}
          title={t('confirm.mcpPolicy.title', 'Give AI assistants more access?')}
          desc={
            <div className="space-y-2">
              <ul className="list-disc space-y-1 ps-5">
                {widened.map((line) => (
                  <li key={line}>{line}</li>
                ))}
              </ul>
              <p>
                {t(
                  'confirm.mcpPolicy.note',
                  "It applies to existing connections at once. You will be asked to verify it's you."
                )}
              </p>
            </div>
          }
          confirmText={t('confirm.mcpPolicy.confirm', 'Save wider policy')}
          destructive
          handleConfirm={save}
        />
      </Card>
      {/* The one save model of a settings form: shown only while the policy
        has unsaved changes, with Discard, Ctrl/Cmd+S and a prompt before
        leaving. A wider policy still asks first. */}
      {canEdit && (
        <SettingsSaveBar
          dirty={changes.length > 0}
          saving={saving}
          saveDisabled={readCount === 0}
          changes={changes}
          onSave={() => (widened.length > 0 ? setConfirming(true) : void save())}
          onDiscard={() => setDraft(draftOf(policy))}
        />
      )}
    </>
  )
}
