'use client'

import { useCallback, useEffect, useId, useMemo, useState } from 'react'
import { toast } from 'sonner'
import { AlertTriangle, ChevronDown, Loader2, Plus, Trash2 } from 'lucide-react'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Textarea } from '@/components/ui/textarea'
import { useTranslation } from '@/context/i18n-provider'
import { EmptyState, RelativeTime } from '@/features/shared'
import { useExamplePlaceholder } from '@/features/shared/lib/example-placeholder'
import { SettingsSaveBar } from '@/features/shared/components/settings-save-bar'
import { SettingsBlock } from '@/features/shared/components/settings-fields'
import { SettingsSection } from '@/features/shared/components/settings-section'
import { AdminApiError } from '@console/lib/admin-api/client'
import { saveOutboundConnections, testOutboundConnection } from '../api/use-platform-settings'
import type {
  OutboundConnectionsInput,
  OutboundConnectionsSettings,
  OutboundProblem,
  OutboundTestResult,
} from '../types'
import {
  ReasonConfirmDialog,
  ServerVariable,
  SettingChangedLine,
  handleSaveConflict,
  withPlaceholder,
} from './console-setting-parts'
import { RoleRequiredNotice } from './role-required-notice'

/** The platform permission that changes the setting and runs a test. */
export const OUTBOUND_PERMISSION = 'platform.settings.network'

const ENV_VAR = 'OPENCTEM_EGRESS_PROXY'
const MAIN = 'main'
const DEFAULT_ROUTE = 'default'
const DIRECT_ROUTE = 'direct'

type TFn = ReturnType<typeof useTranslation>['t']
type Choice = 'environment' | 'direct' | 'proxy'

interface ProxyRow {
  key: number
  id: string
  url: string
  username: string
  password: string
  passwordSet: boolean
  decidesByName?: boolean
  /** The saved address: a test sends the saved password only there. */
  savedUrl: string
  clear: boolean
}

/** The plain name of a destination type. */
export function classLabel(c: string, t: TFn): string {
  switch (c) {
    case 'source_control':
      return t('admin.outbound.class.sourceControl', 'Code hosting')
    case 'ai':
      return t('admin.outbound.class.ai', 'AI providers')
    case 'ticketing':
      return t('admin.outbound.class.ticketing', 'Ticketing')
    case 'imports':
      return t('admin.outbound.class.imports', 'Scanner and import APIs')
    case 'notifications':
      return t('admin.outbound.class.notifications', 'Webhooks and chat')
    case 'identity':
      return t('admin.outbound.class.identity', 'Sign-in providers')
    case 'public_data':
      return t('admin.outbound.class.publicData', 'Vulnerability feeds and updates')
    default:
      return t('admin.outbound.class.other', 'Other')
  }
}

/** What went wrong, and what to do about it, in plain words. */
export function problemText(p: OutboundProblem | undefined, t: TFn): string {
  switch (p) {
    case 'ok':
      return t('admin.outbound.problem.ok', 'Connected.')
    case 'dns':
      return t(
        'admin.outbound.problem.dns',
        'This server cannot look up the name. Use a proxy, or check the server’s DNS.'
      )
    case 'lookup_not_allowed':
      return t(
        'admin.outbound.problem.lookupNotAllowed',
        'This server cannot look up the name, and it is not on the list of names the proxy may look up. Add it under Advanced.'
      )
    case 'blocked':
      return t(
        'admin.outbound.problem.blocked',
        'The address is blocked: it is on the platform’s own network or a private range that is not opened.'
      )
    case 'proxy_unreachable':
      return t(
        'admin.outbound.problem.proxyUnreachable',
        'The proxy cannot be reached. Check its address and port.'
      )
    case 'proxy_auth':
      return t(
        'admin.outbound.problem.proxyAuth',
        'The proxy asks for a sign-in. Check the user name and password.'
      )
    case 'proxy_auth_windows':
      return t(
        'admin.outbound.problem.proxyAuthWindows',
        'The proxy asks for a Windows sign-in (NTLM or Kerberos). The platform can only send a user name and password.'
      )
    case 'proxy_refused':
      return t(
        'admin.outbound.problem.proxyRefused',
        'The proxy refused this destination. Ask your network team to allow it.'
      )
    case 'tls_untrusted':
      return t(
        'admin.outbound.problem.tlsUntrusted',
        'The certificate is not trusted. If the proxy inspects TLS, add its CA certificate under Advanced.'
      )
    case 'timeout':
      return t('admin.outbound.problem.timeout', 'No answer in time.')
    case 'unreachable':
      return t('admin.outbound.problem.unreachable', 'The destination could not be reached.')
    default:
      return t('admin.outbound.problem.failed', 'The request failed.')
  }
}

const lines = (s: string) =>
  s
    .split(/[\n,]/)
    .map((x) => x.trim())
    .filter(Boolean)

interface OutboundConnectionsPanelProps {
  settings: OutboundConnectionsSettings
  canEdit: boolean
  onSaved: () => void
}

/** What the server ignored in its own NO_PROXY, as one quiet note. */
function EnvironmentWarnings({
  warnings,
  t,
}: {
  warnings: NonNullable<OutboundConnectionsSettings['environment_warnings']>
  t: TFn
}) {
  if (warnings.length === 0) return null
  const variable = warnings[0].variable
  const everything = warnings.some((w) => w.entry === '*')
  const ignored = warnings.filter((w) => w.entry !== '*').map((w) => w.entry)
  return (
    <div className="space-y-1 text-cap text-muted-foreground">
      {everything && (
        <p>
          {t(
            'admin.outbound.envEverything',
            '{variable} on the server is *, so the proxy is not used',
            { variable }
          )}
        </p>
      )}
      {ignored.length > 0 && (
        <>
          <p>
            {ignored.length === 1
              ? t(
                  'admin.outbound.envIgnoredOne',
                  '1 entry of {variable} on the server was not understood and is ignored',
                  { variable }
                )
              : t(
                  'admin.outbound.envIgnored',
                  '{count} entries of {variable} on the server were not understood and are ignored',
                  { count: ignored.length, variable }
                )}
          </p>
          <p className="font-mono break-all">{ignored.join(', ')}</p>
        </>
      )}
    </div>
  )
}

/**
 * Settings -> Outbound connections: how the platform reaches outside
 * services. One main choice (server settings, direct, or a proxy); routes per
 * type, more proxies, lists and the CA bundle are folded under Advanced.
 */
export function OutboundConnectionsPanel({
  settings,
  canEdit,
  onSaved,
}: OutboundConnectionsPanelProps) {
  const { t } = useTranslation()
  const example = useExamplePlaceholder()
  const id = useId()

  const initial = useMemo(() => {
    const choice: Choice =
      settings.mode === 'environment' ? 'environment' : settings.default ? 'proxy' : 'direct'
    const rows: ProxyRow[] = settings.proxies.map((p, i) => ({
      key: i,
      id: p.id,
      url: p.url,
      username: p.username ?? '',
      password: '',
      passwordSet: p.password_set,
      decidesByName: p.decides_by_name,
      savedUrl: p.url,
      clear: false,
    }))
    if (!rows.some((r) => r.id === MAIN)) {
      rows.unshift({
        key: rows.length,
        id: MAIN,
        url: '',
        username: '',
        password: '',
        passwordSet: false,
        savedUrl: '',
        clear: false,
      })
    }
    const routes: Record<string, string> = {}
    for (const c of settings.classes) routes[c.class] = c.route || DEFAULT_ROUTE
    return {
      choice,
      rows,
      routes,
      noProxy: settings.no_proxy.join('\n'),
      lookup: settings.proxy_lookup.join('\n'),
      ca: settings.ca_bundle,
    }
  }, [settings])

  const [choice, setChoice] = useState<Choice>(initial.choice)
  const [rows, setRows] = useState<ProxyRow[]>(initial.rows)
  const [routes, setRoutes] = useState(initial.routes)
  const [noProxy, setNoProxy] = useState(initial.noProxy)
  const [lookup, setLookup] = useState(initial.lookup)
  const [ca, setCa] = useState(initial.ca)
  const [nextKey, setNextKey] = useState(initial.rows.length + 1)
  const [confirmOpen, setConfirmOpen] = useState(false)
  const [formError, setFormError] = useState<string | null>(null)

  const reset = useCallback(() => {
    setChoice(initial.choice)
    setRows(initial.rows)
    setRoutes(initial.routes)
    setNoProxy(initial.noProxy)
    setLookup(initial.lookup)
    setCa(initial.ca)
    setFormError(null)
  }, [initial])
  useEffect(reset, [reset])

  const draft = (): OutboundConnectionsInput => ({
    mode: choice === 'environment' ? 'environment' : 'console',
    default: choice === 'proxy' ? MAIN : '',
    proxies: rows
      .filter((r) => r.url.trim() !== '')
      .map((r) => ({
        id: r.id.trim(),
        url: r.url.trim(),
        username: r.username.trim() || undefined,
        password: r.password || undefined,
        clear_password: r.clear || undefined,
      })),
    routes,
    no_proxy: lines(noProxy),
    proxy_lookup: lines(lookup),
    ca_bundle: ca.trim(),
  })
  const savedDraft = JSON.stringify({ ...initial, rows: initial.rows.map((r) => ({ ...r })) })
  const dirty =
    JSON.stringify({ choice, rows, routes, noProxy, lookup, ca }) !==
    JSON.stringify(JSON.parse(savedDraft))

  const main = rows.find((r) => r.id === MAIN)
  const extras = rows.filter((r) => r.id !== MAIN)
  const update = (key: number, patch: Partial<ProxyRow>) =>
    setRows((rs) => rs.map((r) => (r.key === key ? { ...r, ...patch } : r)))
  const addExtra = () => {
    const used = new Set(rows.map((r) => r.id))
    let n = 2
    while (used.has(`proxy${n}`)) n++
    setRows((rs) => [
      ...rs,
      {
        key: nextKey,
        id: `proxy${n}`,
        url: '',
        username: '',
        password: '',
        passwordSet: false,
        savedUrl: '',
        clear: false,
      },
    ])
    setNextKey((k) => k + 1)
  }

  const save = async (reason: string) => {
    setFormError(null)
    try {
      await saveOutboundConnections({ ...draft(), reason, version: settings.version })
      toast.success(t('admin.outbound.saved', 'Outbound connections saved'))
      onSaved()
    } catch (e) {
      if (
        handleSaveConflict(
          e,
          onSaved,
          t(
            'admin.settings.conflict',
            'Another administrator changed this setting. The latest values are shown.'
          )
        )
      )
        return
      if (e instanceof AdminApiError && e.code === 'OUTBOUND_SETTING_INVALID') {
        const reasonText = String((e.details as { reason?: string } | undefined)?.reason ?? '')
        const text = t('admin.outbound.invalid', 'Not saved: {reason}', { reason: reasonText })
        setFormError(text)
        throw new Error(text)
      }
      if (e instanceof AdminApiError && e.code === 'OUTBOUND_PASSWORD_NEEDS_KEY') {
        const text = t(
          'admin.outbound.needsKey',
          'A proxy password can be saved only when the server has an encryption key.'
        )
        setFormError(text)
        throw new Error(text)
      }
      throw e
    }
  }

  const envProxy = settings.environment[MAIN] ?? Object.values(settings.environment)[0]
  const routeChoices = [
    { value: DEFAULT_ROUTE, label: t('admin.outbound.route.default', 'Same as above') },
    { value: DIRECT_ROUTE, label: t('admin.outbound.route.direct', 'Directly') },
    ...rows
      .filter((r) => r.url.trim() !== '')
      .map((r) => ({
        value: r.id,
        label: r.id === MAIN ? t('admin.outbound.route.main', 'Main proxy') : r.id,
      })),
  ]

  return (
    <>
      {settings.stored_invalid && (
        <Alert>
          <AlertTriangle className="size-4" aria-hidden />
          <AlertTitle>
            {t('admin.outbound.invalidTitle', 'The saved settings are not used')}
          </AlertTitle>
          <AlertDescription>
            {t(
              'admin.outbound.invalidDesc',
              'They no longer pass the checks, so the server settings apply until you save again.'
            )}
          </AlertDescription>
        </Alert>
      )}

      <SettingsSection
        framed
        id={`${id}-main`}
        title={t('admin.outbound.mainTitle', 'How this server reaches the internet')}
        description={t(
          'admin.outbound.mainDesc',
          'For code hosts, AI providers, Jira, webhooks, sign-in providers and feeds, not e-mail.'
        )}
        meta={<SettingChangedLine change={settings} />}
      >
        <SettingsBlock>
          <RadioGroup
            value={choice}
            onValueChange={(v) => setChoice(v as Choice)}
            disabled={!canEdit}
            className="space-y-2"
          >
            <div className="flex items-start gap-2">
              <RadioGroupItem value="environment" id={`${id}-env`} />
              <Label htmlFor={`${id}-env`} className="block space-y-0.5 font-normal">
                <span className="block font-medium">
                  {t('admin.outbound.choice.environment', 'Server settings')}
                </span>
                <span className="block text-body text-muted-foreground">
                  {envProxy
                    ? t('admin.outbound.choice.environmentProxy', 'Through {proxy}', {
                        proxy: envProxy,
                      })
                    : t('admin.outbound.choice.environmentNone', 'Directly (no proxy is set)')}
                </span>
                {choice === 'environment' && (
                  <span className="block text-cap text-muted-foreground">
                    {withPlaceholder(
                      t(
                        'admin.outbound.envHint',
                        'Set on the server with {name} or HTTPS_PROXY, unless another choice is saved here.',
                        {
                          name: '\u0000',
                        }
                      ),
                      <ServerVariable name={ENV_VAR} />
                    )}
                  </span>
                )}
              </Label>
            </div>
            <div className="flex items-start gap-2">
              <RadioGroupItem value="direct" id={`${id}-direct`} />
              <Label htmlFor={`${id}-direct`} className="font-medium">
                {t('admin.outbound.choice.direct', 'Directly')}
              </Label>
            </div>
            <div className="flex items-start gap-2">
              <RadioGroupItem value="proxy" id={`${id}-proxy`} />
              <Label htmlFor={`${id}-proxy`} className="font-medium">
                {t('admin.outbound.choice.proxy', 'Through a proxy')}
              </Label>
            </div>
          </RadioGroup>
          <EnvironmentWarnings warnings={settings.environment_warnings ?? []} t={t} />
          {choice === 'proxy' && main && (
            <ProxyFields row={main} canEdit={canEdit} onChange={(p) => update(main.key, p)} t={t} />
          )}
          {formError && <p className="text-body text-destructive">{formError}</p>}
        </SettingsBlock>
      </SettingsSection>

      <Collapsible>
        <CollapsibleTrigger asChild>
          <Button variant="ghost" className="-ms-3 gap-1.5">
            <ChevronDown className="size-4" aria-hidden />
            {t('admin.outbound.advanced', 'Advanced')}
          </Button>
        </CollapsibleTrigger>
        <CollapsibleContent className="space-y-6 pt-4">
          <SettingsSection
            framed
            id={`${id}-routes`}
            title={t('admin.outbound.routesTitle', 'Route per type')}
          >
            <SettingsBlock>
              <ul className="space-y-2">
                {settings.classes.map((c) => (
                  <li key={c.class} className="flex items-center justify-between gap-3">
                    <span id={`${id}-route-${c.class}`} className="text-body">
                      {classLabel(c.class, t)}
                    </span>
                    <Select
                      value={routes[c.class] ?? DEFAULT_ROUTE}
                      onValueChange={(v) => setRoutes((rs) => ({ ...rs, [c.class]: v }))}
                      disabled={!canEdit}
                    >
                      <SelectTrigger aria-labelledby={`${id}-route-${c.class}`}>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {routeChoices.map((o) => (
                          <SelectItem key={o.value} value={o.value}>
                            {o.label}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </li>
                ))}
              </ul>
            </SettingsBlock>
          </SettingsSection>

          <SettingsSection
            framed
            id={`${id}-extra`}
            title={t('admin.outbound.extraTitle', 'More proxies')}
            actions={
              canEdit &&
              rows.length < settings.max_proxies && (
                <Button variant="outline" onClick={addExtra}>
                  <Plus className="me-1.5 size-4" aria-hidden />
                  {t('admin.outbound.addProxy', 'Add proxy')}
                </Button>
              )
            }
          >
            <SettingsBlock>
              {extras.length === 0 && (
                <EmptyState
                  card={false}
                  title={t(
                    'admin.outbound.extraNone',
                    'None. Add one to send some types another way.'
                  )}
                />
              )}
              {extras.map((r) => (
                <div key={r.key} className="space-y-2 border-b pb-3 last:border-b-0">
                  <div className="flex items-center justify-between gap-2">
                    <Badge variant="outline" className="font-mono">
                      {r.id}
                    </Badge>
                    {canEdit && (
                      <Button
                        variant="ghost"
                        size="icon"
                        onClick={() => setRows((rs) => rs.filter((x) => x.key !== r.key))}
                        aria-label={t('admin.outbound.removeProxy', 'Remove {name}', {
                          name: r.id,
                        })}
                      >
                        <Trash2 className="size-4" aria-hidden />
                      </Button>
                    )}
                  </div>
                  <ProxyFields row={r} canEdit={canEdit} onChange={(p) => update(r.key, p)} t={t} />
                </div>
              ))}
            </SettingsBlock>
          </SettingsSection>

          <ListField
            id={`${id}-noproxy`}
            title={t('admin.outbound.noProxyTitle', 'Reach directly')}
            hint={t(
              'admin.outbound.noProxyHint',
              'Hosts, suffixes, addresses or ranges that skip the proxy, besides opened private ranges.'
            )}
            value={noProxy}
            onChange={setNoProxy}
            canEdit={canEdit}
            placeholder={example('git.example.com\n.internal.example.com')}
          />
          <ListField
            id={`${id}-lookup`}
            title={t('admin.outbound.lookupTitle', 'Names the proxy may look up')}
            hint={t(
              'admin.outbound.lookupHint',
              'Names only the proxy can look up, or a proxy that allows by name, besides well-known services, one per line.'
            )}
            value={lookup}
            onChange={setLookup}
            canEdit={canEdit}
            placeholder={example('gitlab.example.com\n*.example.net')}
          />
          <ListField
            id={`${id}-ca`}
            title={t('admin.outbound.caTitle', 'Proxy CA certificate')}
            hint={t(
              'admin.outbound.caHint',
              'The CA certificate (PEM) of a proxy that inspects TLS, trusted only on proxied connections.'
            )}
            value={ca}
            onChange={setCa}
            canEdit={canEdit}
            placeholder={example('-----BEGIN CERTIFICATE-----')}
            mono
          />
          {settings.ca_certs.length > 0 && (
            <ul className="space-y-1 text-cap text-muted-foreground">
              {settings.ca_certs.map((c) => (
                <li key={c.sha256} className="[overflow-wrap:anywhere]">
                  {t('admin.outbound.caCert', '{subject}, valid until {date}', {
                    subject: c.subject,
                    date: c.not_after,
                  })}
                </li>
              ))}
            </ul>
          )}
        </CollapsibleContent>
      </Collapsible>

      {canEdit ? (
        <SettingsSaveBar
          className="basis-full"
          dirty={dirty}
          onSave={() => setConfirmOpen(true)}
          onDiscard={reset}
        />
      ) : (
        <RoleRequiredNotice permission={OUTBOUND_PERMISSION} />
      )}

      <StatusSection settings={settings} canTest={canEdit} draft={dirty ? draft : undefined} />

      <ReasonConfirmDialog
        open={confirmOpen}
        onOpenChange={setConfirmOpen}
        title={t('admin.outbound.confirmTitle', 'Change outbound connections?')}
        desc={t(
          'admin.outbound.confirmDesc',
          'Every organization’s integrations use the new route from the next request, and every administrator is told.'
        )}
        confirmText={t('admin.outbound.confirmButton', 'Save')}
        onConfirm={save}
      />
    </>
  )
}

function ProxyFields({
  row,
  canEdit,
  onChange,
  t,
}: {
  row: ProxyRow
  canEdit: boolean
  onChange: (p: Partial<ProxyRow>) => void
  t: TFn
}) {
  const id = useId()
  const example = useExamplePlaceholder()
  const moved =
    row.passwordSet && !row.clear && row.password === '' && row.url.trim() !== row.savedUrl
  return (
    <div className="grid gap-3 sm:max-w-160 sm:grid-cols-3">
      <div className="space-y-1.5 sm:col-span-3">
        <Label htmlFor={`${id}-url`}>{t('admin.outbound.proxyAddress', 'Proxy address')}</Label>
        <Input
          id={`${id}-url`}
          value={row.url}
          onChange={(e) => onChange({ url: e.target.value })}
          disabled={!canEdit}
          placeholder={example('http://proxy.example.com:3128')}
          autoComplete="off"
          spellCheck={false}
          className="font-mono"
        />
      </div>
      <div className="space-y-1.5">
        <Label htmlFor={`${id}-user`}>{t('admin.outbound.proxyUser', 'User (optional)')}</Label>
        <Input
          id={`${id}-user`}
          value={row.username}
          onChange={(e) => onChange({ username: e.target.value })}
          disabled={!canEdit}
          autoComplete="off"
        />
      </div>
      <div className="space-y-1.5 sm:col-span-2">
        <Label htmlFor={`${id}-pw`}>{t('admin.outbound.proxyPassword', 'Password')}</Label>
        <div className="flex items-center gap-2">
          <Input
            id={`${id}-pw`}
            type="password"
            value={row.password}
            onChange={(e) => onChange({ password: e.target.value, clear: false })}
            disabled={!canEdit}
            autoComplete="new-password"
            placeholder={
              row.passwordSet && !row.clear
                ? t('admin.outbound.passwordSet', 'Set. Type to replace.')
                : ''
            }
          />
          {canEdit && row.passwordSet && !row.clear && (
            <Button variant="ghost" onClick={() => onChange({ clear: true, password: '' })}>
              {t('admin.outbound.passwordClear', 'Remove')}
            </Button>
          )}
        </div>
        {moved && (
          <p className="text-cap text-muted-foreground">
            {t(
              'admin.outbound.passwordMoved',
              'Type the password again to test the new address. A test never sends the saved one there.'
            )}
          </p>
        )}
      </div>
      {row.decidesByName && row.url.trim() === row.savedUrl && (
        <p className="text-cap text-muted-foreground sm:col-span-3">
          {t('admin.outbound.decidesByName', 'This proxy decides by name.')}
        </p>
      )}
    </div>
  )
}

function ListField(p: {
  id: string
  title: string
  hint: string
  value: string
  onChange: (v: string) => void
  canEdit: boolean
  placeholder: string
  mono?: boolean
}) {
  return (
    <SettingsSection framed id={p.id} title={p.title} description={p.hint}>
      <SettingsBlock>
        <Textarea
          aria-label={p.title}
          value={p.value}
          onChange={(e) => p.onChange(e.target.value)}
          disabled={!p.canEdit}
          placeholder={p.placeholder}
          rows={4}
          spellCheck={false}
          className={p.mono ? 'font-mono text-cap' : undefined}
        />
      </SettingsBlock>
    </SettingsSection>
  )
}

/** Each type's route and recent outcomes, with a test per type. */
function StatusSection({
  settings,
  canTest,
  draft,
}: {
  settings: OutboundConnectionsSettings
  canTest: boolean
  draft?: () => OutboundConnectionsInput
}) {
  const { t } = useTranslation()
  const id = useId()
  const [busy, setBusy] = useState<string | null>(null)
  const [results, setResults] = useState<Record<string, OutboundTestResult | string>>({})

  const run = async (cls: string) => {
    setBusy(cls)
    try {
      const res = await testOutboundConnection({ class: cls, draft: draft?.() })
      setResults((r) => ({ ...r, [cls]: res }))
    } catch (e) {
      const text =
        e instanceof AdminApiError && e.status === 429
          ? t('admin.outbound.test.tooMany', 'Too many tests. Wait a minute and try again.')
          : e instanceof Error
            ? e.message
            : t('admin.outbound.problem.failed', 'The request failed.')
      setResults((r) => ({ ...r, [cls]: text }))
    } finally {
      setBusy(null)
    }
  }

  return (
    <SettingsSection
      framed
      id={`${id}-status`}
      title={t('admin.outbound.statusTitle', 'Status')}
      description={
        draft
          ? t('admin.outbound.statusDraft', 'Tests use your unsaved changes.')
          : t('admin.outbound.statusDesc', 'Recent requests from this server.')
      }
    >
      <SettingsBlock>
        <ul className="divide-y rounded-lg border" data-testid="outbound-status">
          {settings.classes.map((c) => {
            const res = results[c.class]
            return (
              <li
                key={c.class}
                className="flex flex-col gap-2 p-3 sm:flex-row sm:items-start sm:justify-between"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium">{classLabel(c.class, t)}</span>
                    <Badge variant="outline" className="[overflow-wrap:anywhere]">
                      {c.in_force || t('admin.outbound.route.direct', 'Directly')}
                    </Badge>
                  </div>
                  <p className="text-cap text-muted-foreground">
                    {c.status.last_success ? (
                      <>
                        {t('admin.outbound.lastOk', 'Last worked')}{' '}
                        <RelativeTime date={c.status.last_success} />
                      </>
                    ) : (
                      t('admin.outbound.noTraffic', 'No requests yet')
                    )}
                    {c.status.failed_24h > 0 &&
                      ` ${t('admin.outbound.failed24h', 'Failed in 24 hours: {count}', {
                        count: c.status.failed_24h,
                      })}`}
                  </p>
                  {c.status.last_failure && c.status.last_problem && (
                    <p className="text-cap text-muted-foreground">
                      {t('admin.outbound.lastFailure', 'Last failure')}{' '}
                      <RelativeTime date={c.status.last_failure} />:{' '}
                      {problemText(c.status.last_problem, t)}
                    </p>
                  )}
                  {res !== undefined && (
                    <p
                      className={
                        typeof res !== 'string' && res.result === 'ok'
                          ? 'text-body'
                          : 'text-body text-destructive'
                      }
                      data-testid={`outbound-result-${c.class}`}
                    >
                      {typeof res === 'string' ? res : problemText(res.result, t)}
                    </p>
                  )}
                </div>
                {canTest && (
                  <Button
                    variant="outline"
                    size="sm"
                    className="shrink-0"
                    disabled={busy !== null}
                    onClick={() => void run(c.class)}
                  >
                    {busy === c.class && (
                      <Loader2 className="me-1.5 size-4 animate-spin" aria-hidden />
                    )}
                    {t('admin.outbound.test.run', 'Test')}
                  </Button>
                )}
              </li>
            )
          })}
        </ul>
      </SettingsBlock>
    </SettingsSection>
  )
}
