'use client'

/**
 * Create or edit a Tenable.sc connector (api RFC-047). The connector runs as
 * its own image (ghcr.io/openctemio/connector-tenable), paired like a sensor;
 * the platform stores no Tenable credentials and no Tenable URL: the keys
 * live in the connector's config. Here the owner picks the connector's sensor
 * and the instance name used in its config.
 */

import { useEffect, useMemo, useState } from 'react'
import { toast } from 'sonner'
import { ChevronDown, ServerCog } from 'lucide-react'

import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogBody,
} from '@/components/ui/dialog'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import { ChoiceGroup, type ChoiceOption } from '@/components/ui/choice-group'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import {
  useCreateIntegrationApi,
  useTenableScPlacementApi,
  useUpdateIntegrationApi,
} from '@/features/integrations/api/use-integrations-api'
import {
  COVERAGE_ROTATIONS,
  DEFAULT_CONNECTOR_SETTINGS,
  DEFAULT_PLATFORM_SETTINGS,
  MAX_ROTATION_WAIT_HOURS,
  MIN_ROTATION_WAIT_HOURS,
  connectorConfig,
  connectorSensorOptions,
  connectorSettingsError,
  placementOf,
  platformConnectorConfig,
  platformCredentials,
  platformSettingsError,
  readConnectorSettings,
  readPlatformSettings,
  readTenableSync,
  type ConnectorSettings,
  type CoverageRotation,
  type Placement,
  type PlatformSettings,
} from '@/features/integrations/lib/tenable-sc'
import type { Integration } from '@/features/integrations/types/integration.types'
import { useAllSensors } from '@/lib/api/sensor-hooks'
import { useTranslation } from '@/context/i18n-provider'
import { useExamplePlaceholder } from '@/features/shared/lib/example-placeholder'
import { CatalogSelect } from './catalog-select'
import { CodeBlock } from '@/features/shared/components/code-block'
import { SecretField } from '@/features/shared/components/secret-field'

const SEVERITIES = [
  { value: 0, key: 'tenableSc.dialog.severity.info' },
  { value: 1, key: 'tenableSc.dialog.severity.low' },
  { value: 2, key: 'tenableSc.dialog.severity.medium' },
  { value: 3, key: 'tenableSc.dialog.severity.high' },
  { value: 4, key: 'tenableSc.dialog.severity.critical' },
]

/**
 * The license rotation modes that state what they need besides the hint.
 * The label, hint and need texts are the tenableSc.dialog.rotationMode,
 * rotationHint and rotationNeeds catalog entries.
 */
const ROTATION_NEEDS: Partial<Record<CoverageRotation, true>> = {
  aging: true,
  purge: true,
  recycle: true,
}

/** The connector image an administrator runs next to Tenable.sc. */
export const CONNECTOR_IMAGE = 'ghcr.io/openctemio/connector-tenable'

/** The docker command that runs the connector (the pairing code comes from Settings > Sensors). */
export const CONNECTOR_RUN_COMMAND = [
  'docker run -d --name connector-tenable --restart unless-stopped \\',
  '  --read-only --cap-drop ALL --security-opt no-new-privileges:true \\',
  '  -e SENSOR_API_URL=<this console URL> -e SENSOR_PAIRING_CODE=<code> \\',
  '  -v connector-tenable-data:/var/lib/openctem \\',
  '  -v /etc/openctem/connectors:/etc/openctem/connectors:ro \\',
  '  -v /run/secrets/tenable-sc:/run/secrets/tenable-sc:ro \\',
  `  ${CONNECTOR_IMAGE}:<version>`,
].join('\n')

interface TenableConnectorDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  /** Edit this connector; create one when absent. */
  integration?: Integration
  onSaved: () => void
}

export function TenableConnectorDialog({
  open,
  onOpenChange,
  integration,
  onSaved,
}: TenableConnectorDialogProps) {
  const { t } = useTranslation()
  const editing = Boolean(integration)
  const [name, setName] = useState('')
  const [settings, setSettings] = useState<ConnectorSettings>(DEFAULT_CONNECTOR_SETTINGS)
  const [placement, setPlacement] = useState<Placement>('sensor')
  const [platform, setPlatform] = useState<PlatformSettings>(DEFAULT_PLATFORM_SETTINGS)
  const [moreOpen, setMoreOpen] = useState(false)
  const { data: placementData } = useTenableScPlacementApi(open)
  const platformAvailable = placementData?.platform.available === true
  const platformReason = platformAvailable
    ? undefined
    : t(
        `tenableSc.dialog.placement.reason.${placementData?.platform.reason ?? 'unknown'}`,
        t(
          'tenableSc.dialog.placement.reason.unknown',
          "This platform's connector is not available."
        )
      )
  const { data: sensorsData, isLoading: sensorsLoading } = useAllSensors(undefined, open)
  const options = useMemo(() => connectorSensorOptions(sensorsData?.items), [sensorsData?.items])
  const catalog = readTenableSync(integration).catalog

  const { trigger: create, isMutating: creating } = useCreateIntegrationApi()
  const { trigger: update, isMutating: updating } = useUpdateIntegrationApi(integration?.id ?? '')

  useEffect(() => {
    if (!open) {
      // A closed dialog keeps no keys; a failed save leaves it open.
      setPlatform(DEFAULT_PLATFORM_SETTINGS)
      return
    }
    setName(integration?.name ?? 'Tenable.sc')
    setSettings(integration ? readConnectorSettings(integration) : DEFAULT_CONNECTOR_SETTINGS)
    setPlacement(placementOf(integration))
    setPlatform(integration ? readPlatformSettings(integration) : DEFAULT_PLATFORM_SETTINGS)
    setMoreOpen(false)
  }, [open, integration])

  const set = (patch: Partial<ConnectorSettings>) => setSettings((s) => ({ ...s, ...patch }))
  const setP = (patch: Partial<PlatformSettings>) => setPlatform((p) => ({ ...p, ...patch }))
  const onPlatform = placement === 'platform'
  const placementOptions: ChoiceOption<Placement>[] = [
    {
      value: 'sensor',
      label: t('tenableSc.dialog.placement.sensor', 'My own connector'),
      hint: t(
        'tenableSc.dialog.placement.sensorHint',
        'A sensor you run next to Tenable.sc. The Tenable.sc API keys stay in its config.'
      ),
    },
    {
      value: 'platform',
      label: t('tenableSc.dialog.placement.platform', 'This platform'),
      hint: t(
        'tenableSc.dialog.placement.platformHint',
        "The platform's own connector reaches your Tenable.sc from this installation. Your API keys are stored encrypted and sent only to that connector, for each job."
      ),
      disabled: !platformAvailable,
      disabledReason: platformReason,
    },
  ]
  const selected = options.find((o) => o.sensor.id === settings.sensorId)

  async function save() {
    const settingsProblem =
      connectorSettingsError(settings, placement) ??
      (onPlatform ? platformSettingsError(platform, editing) : null)
    const problem = !name.trim()
      ? t('tenableSc.dialog.enterName', 'Enter a name')
      : settingsProblem && t(settingsProblem.key, settingsProblem.fallback)
    if (problem) {
      toast.error(problem)
      return
    }
    const config = onPlatform
      ? platformConnectorConfig(settings, platform, integration?.config)
      : connectorConfig(settings, integration?.config)
    // Write-only keys: sent when typed, left out on edit to keep the stored ones.
    const platformBody = onPlatform
      ? { base_url: platform.baseUrl.trim(), credentials: platformCredentials(platform) }
      : {}
    try {
      if (integration) {
        await update({ name: name.trim(), config, ...platformBody })
        toast.success(t('tenableSc.dialog.updated', 'Connector updated'))
      } else {
        await create({
          name: name.trim(),
          category: 'security',
          provider: 'tenable',
          auth_type: 'api_key',
          config,
          ...platformBody,
        })
        toast.success(
          t(
            'tenableSc.dialog.added',
            'Connector added. The first sync starts within a few minutes.'
          )
        )
      }
      onSaved()
      onOpenChange(false)
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : t('tenableSc.dialog.failed', 'Request failed')
      )
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            {editing
              ? t('tenableSc.dialog.editTitle', 'Edit Tenable.sc connector')
              : t('tenableSc.dialog.title', 'Connect Tenable.sc')}
            <Badge variant="outline">{t('tenableSc.beta', 'Beta')}</Badge>
          </DialogTitle>
          <DialogDescription>
            {onPlatform
              ? t(
                  'tenableSc.dialog.descriptionPlatform',
                  "The platform's own connector pulls from Tenable.sc and launches its scans, so there is nothing to install."
                )
              : t(
                  'tenableSc.dialog.description',
                  'The Tenable.sc connector runs as its own container next to your Tenable.sc, paired like a sensor. It pulls from Tenable.sc and launches its scans; the Tenable.sc API keys stay in its config, and {product} never stores them.'
                )}
          </DialogDescription>
        </DialogHeader>

        <DialogBody>
          <div className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="tsc-name">{t('tenableSc.dialog.name', 'Name')}</Label>
              <Input id="tsc-name" value={name} onChange={(e) => setName(e.target.value)} />
            </div>

            {!editing && (
              <div className="space-y-2">
                <p className="text-sm font-medium">
                  {t('tenableSc.dialog.placement.label', 'Where the connector runs')}
                </p>
                <ChoiceGroup
                  label={t('tenableSc.dialog.placement.label', 'Where the connector runs')}
                  value={placement}
                  options={placementOptions}
                  onValueChange={setPlacement}
                  data-testid="tsc-placement"
                />
              </div>
            )}

            {onPlatform ? (
              <PlatformFields
                editing={editing}
                value={platform}
                onChange={setP}
                moreOpen={moreOpen}
                onMoreOpenChange={setMoreOpen}
              />
            ) : (
              <>
                <div className="space-y-2">
                  <Label htmlFor="tsc-sensor">
                    {t('tenableSc.dialog.sensor', 'Connector sensor')}{' '}
                    <span className="text-destructive">*</span>
                  </Label>
                  <Select
                    value={settings.sensorId || undefined}
                    onValueChange={(v) => set({ sensorId: v })}
                  >
                    <SelectTrigger
                      id="tsc-sensor"
                      aria-label={t('tenableSc.dialog.sensor', 'Connector sensor')}
                    >
                      <SelectValue
                        placeholder={
                          sensorsLoading
                            ? t('tenableSc.dialog.loadingSensors', 'Loading sensors…')
                            : options.length === 0
                              ? t('tenableSc.dialog.noSensor', 'No active sensor of your own')
                              : t('tenableSc.dialog.chooseSensor', 'Choose the connector')
                        }
                      />
                    </SelectTrigger>
                    <SelectContent>
                      {options.map(({ sensor, runsConnector }) => (
                        <SelectItem key={sensor.id} value={sensor.id}>
                          {sensor.name}
                          {runsConnector
                            ? ` (${t('tenableSc.dialog.runsConnector', 'runs the connector')})`
                            : ` (${t('tenableSc.dialog.notConnector', 'not the connector')})`}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  {selected && !selected.runsConnector && (
                    <p className="text-xs text-warning">
                      {t(
                        'tenableSc.dialog.notConnectorHint',
                        'This sensor does not report the Tenable.sc connector. Pick the sensor of the connector image; syncs are refused until it reports the connector.'
                      )}
                    </p>
                  )}
                  {!editing && (
                    <div className="space-y-1.5 rounded-lg border p-3">
                      <p className="text-xs font-medium">
                        {t(
                          'tenableSc.dialog.installTitle',
                          'No connector yet? Run it next to Tenable.sc'
                        )}
                      </p>
                      <p className="text-muted-foreground text-xs">
                        {t(
                          'tenableSc.dialog.installHint',
                          'Add a sensor in Settings > Sensors with the scanner-connector profile to get a pairing code, write the connector config (instances, allow-lists, key file paths), then run:'
                        )}
                      </p>
                      <CodeBlock command className="bg-muted rounded p-2">
                        {CONNECTOR_RUN_COMMAND}
                      </CodeBlock>
                      <p className="text-muted-foreground text-xs">
                        {t(
                          'tenableSc.dialog.installDocs',
                          'Config keys, the least-privilege Tenable.sc user and image verification: github.com/openctemio/connector-tenable.'
                        )}
                      </p>
                    </div>
                  )}
                </div>

                <div className="space-y-2">
                  <Label htmlFor="tsc-instance">
                    {t('tenableSc.dialog.instance', 'Instance name')}
                  </Label>
                  <Input
                    id="tsc-instance"
                    value={settings.instance}
                    onChange={(e) => set({ instance: e.target.value.trim().toLowerCase() })}
                  />
                  <p className="text-muted-foreground text-xs">
                    {t(
                      'tenableSc.dialog.instanceHint',
                      'The name of the Tenable.sc instance in the connector config ("default" for the environment-variable setup).'
                    )}
                  </p>
                </div>
              </>
            )}

            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-2">
                <Label htmlFor="tsc-severity">
                  {t('tenableSc.dialog.pullFindings', 'Pull findings')}
                </Label>
                <Select
                  value={String(settings.minSeverity)}
                  onValueChange={(v) => set({ minSeverity: Number(v) })}
                >
                  <SelectTrigger
                    id="tsc-severity"
                    aria-label={t('tenableSc.dialog.minSeverity', 'Minimum severity')}
                  >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {SEVERITIES.map((s) => (
                      <SelectItem key={s.value} value={String(s.value)}>
                        {t(s.key)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <Label htmlFor="tsc-full">
                  {t('tenableSc.dialog.fullSyncDays', 'Full sync every (days)')}
                </Label>
                <Input
                  id="tsc-full"
                  type="number"
                  min={1}
                  max={90}
                  value={settings.fullSyncDays}
                  onChange={(e) => set({ fullSyncDays: Number(e.target.value) || 0 })}
                />
              </div>
            </div>

            <div className="flex items-center justify-between gap-3 rounded-lg border p-3">
              <div>
                <Label htmlFor="tsc-in-scope">
                  {t('scope.connector.assetsInScope', 'Assets are in scope')}
                </Label>
                <p className="text-muted-foreground text-xs">
                  {t(
                    'scope.connector.assetsInScopeHint',
                    'After each sync, the public names and addresses this connector syncs get their exact scope entries, so scans may reach them. Turning this off keeps the entries already added.'
                  )}
                </p>
              </div>
              <Switch
                id="tsc-in-scope"
                checked={settings.assetsInScope}
                onCheckedChange={(v) => set({ assetsInScope: v })}
              />
            </div>

            <div className="space-y-3 rounded-lg border p-3">
              <div className="flex items-center justify-between gap-3">
                <div>
                  <Label htmlFor="tsc-coverage">
                    {t('tenableSc.dialog.coverage', 'Rolling coverage')}
                  </Label>
                  <p className="text-muted-foreground text-xs">
                    {t(
                      'tenableSc.dialog.coverageHint',
                      'Scan the inventory in license-sized batches through this connector.'
                    )}
                  </p>
                </div>
                <Switch
                  id="tsc-coverage"
                  checked={settings.coverageEnabled}
                  onCheckedChange={(v) => set({ coverageEnabled: v })}
                />
              </div>
              {settings.coverageEnabled && (
                <div className="space-y-3">
                  <CatalogSelect
                    id="tsc-cov-policy"
                    label={t('tenableSc.dialog.scanPolicy', 'Scan policy')}
                    items={catalog?.policies}
                    value={settings.coveragePolicyId}
                    onChange={(v) => set({ coveragePolicyId: v })}
                    required
                  />
                  <CatalogSelect
                    id="tsc-cov-repo"
                    label={t('tenableSc.dialog.scanRepository', 'Scan repository')}
                    items={catalog?.scanRepositories}
                    value={settings.coverageRepositoryId}
                    onChange={(v) => set({ coverageRepositoryId: v })}
                    required
                  />
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div className="space-y-2">
                      <Label htmlFor="tsc-cap">
                        {t('tenableSc.dialog.licenseCap', 'License cap (optional)')}
                      </Label>
                      <Input
                        id="tsc-cap"
                        type="number"
                        min={0}
                        value={settings.licenseCap || ''}
                        placeholder={t(
                          'tenableSc.dialog.licenseCapPlaceholder',
                          'Tenable.sc license'
                        )}
                        onChange={(e) => set({ licenseCap: Number(e.target.value) || 0 })}
                      />
                    </div>
                    <div className="space-y-2">
                      <Label htmlFor="tsc-margin">
                        {t('tenableSc.dialog.safetyMargin', 'Safety margin (IPs)')}
                      </Label>
                      <Input
                        id="tsc-margin"
                        type="number"
                        min={0}
                        value={settings.safetyMargin || ''}
                        placeholder="0"
                        onChange={(e) => set({ safetyMargin: Number(e.target.value) || 0 })}
                      />
                    </div>
                  </div>
                  <RotationFields settings={settings} onChange={set} />
                </div>
              )}
            </div>

            {!onPlatform && (
              <div className="bg-muted/50 flex gap-2 rounded-lg border p-3">
                <ServerCog className="text-muted-foreground mt-0.5 h-4 w-4 shrink-0" />
                <p className="text-muted-foreground text-xs">
                  {t(
                    'tenableSc.dialog.ownerLimits',
                    "What the connector may read and which policies and repositories scans may use are set by the connector's owner in its config; {product} can only ask within them."
                  )}
                </p>
              </div>
            )}
          </div>
        </DialogBody>

        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t('tenableSc.dialog.cancel', 'Cancel')}
          </Button>
          <Button onClick={save} disabled={creating || updating}>
            {editing
              ? t('tenableSc.dialog.save', 'Save')
              : t('tenableSc.dialog.connect', 'Connect')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/** License rotation: the mode, the acknowledgement it needs and the aging wait. */
export function RotationFields({
  settings,
  onChange,
}: {
  settings: ConnectorSettings
  onChange: (patch: Partial<ConnectorSettings>) => void
}) {
  const { t } = useTranslation()
  const rotation = settings.rotation
  return (
    <div className="space-y-3 border-t pt-3">
      <div className="space-y-2">
        <Label htmlFor="tsc-rotation">{t('tenableSc.dialog.rotation', 'License rotation')}</Label>
        <Select
          value={rotation}
          onValueChange={(v) => onChange({ rotation: v as CoverageRotation })}
        >
          <SelectTrigger
            id="tsc-rotation"
            aria-label={t('tenableSc.dialog.rotation', 'License rotation')}
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {COVERAGE_ROTATIONS.map((r) => (
              <SelectItem key={r} value={r}>
                {t(`tenableSc.dialog.rotationMode.${r}`)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <p className="text-muted-foreground text-xs" data-testid="tsc-rotation-hint">
          {t(`tenableSc.dialog.rotationHint.${rotation}`)}
        </p>
        {ROTATION_NEEDS[rotation] && (
          <p className="text-muted-foreground text-xs" data-testid="tsc-rotation-needs">
            {t(`tenableSc.dialog.rotationNeeds.${rotation}`)}
          </p>
        )}
      </div>
      {rotation !== 'off' && (
        <>
          <div className="flex items-start gap-2">
            <Checkbox
              id="tsc-rotation-ack"
              checked={settings.rotationAcknowledged}
              onCheckedChange={(v) => onChange({ rotationAcknowledged: v === true })}
              className="mt-0.5"
            />
            <Label htmlFor="tsc-rotation-ack" className="text-xs leading-snug font-normal">
              {t(
                'tenableSc.dialog.rotationAck',
                "I confirm this organization's Tenable license terms allow rotating more assets through the license than it holds"
              )}{' '}
              <span className="text-destructive">*</span>
            </Label>
          </div>
          {rotation === 'aging' && (
            <div className="space-y-2">
              <Label htmlFor="tsc-rotation-wait">
                {t('tenableSc.dialog.rotationWait', 'Wait after a batch (hours)')}
              </Label>
              <Input
                id="tsc-rotation-wait"
                type="number"
                min={MIN_ROTATION_WAIT_HOURS}
                max={MAX_ROTATION_WAIT_HOURS}
                value={settings.rotationWaitHours || ''}
                onChange={(e) => onChange({ rotationWaitHours: Number(e.target.value) || 0 })}
              />
              <p className="text-muted-foreground text-xs">
                {t(
                  'tenableSc.dialog.rotationWaitHint',
                  "24 to 72 hours, 26 by default. Lifetimes apply only at Tenable.sc's nightly cleanup, so a shorter wait cannot see the license freed; the license check before each batch confirms the capacity."
                )}
              </p>
            </div>
          )}
        </>
      )}
    </div>
  )
}

/** What "This platform" needs: the address, the write-only keys, repositories and the optional rest. */
function PlatformFields({
  editing,
  value,
  onChange,
  moreOpen,
  onMoreOpenChange,
}: {
  editing: boolean
  value: PlatformSettings
  onChange: (patch: Partial<PlatformSettings>) => void
  moreOpen: boolean
  onMoreOpenChange: (open: boolean) => void
}) {
  const { t } = useTranslation()
  const example = useExamplePlaceholder()
  const required = <span className="text-destructive">*</span>
  return (
    <div className="space-y-4" data-testid="tsc-platform-fields">
      <div className="space-y-2">
        <Label htmlFor="tsc-url">
          {t('tenableSc.dialog.platform.url', 'Tenable.sc address')} {required}
        </Label>
        <Input
          id="tsc-url"
          type="url"
          inputMode="url"
          autoComplete="off"
          placeholder={example('https://tenable.example.com')}
          value={value.baseUrl}
          onChange={(e) => onChange({ baseUrl: e.target.value })}
        />
      </div>
      <div className="grid gap-4 sm:grid-cols-2">
        <div className="space-y-2">
          <Label htmlFor="tsc-access-key">
            {t('tenableSc.dialog.platform.accessKey', 'Access key')} {!editing && required}
          </Label>
          <SecretField
            id="tsc-access-key"
            value={value.accessKey}
            onChange={(e) => onChange({ accessKey: e.target.value })}
          />
        </div>
        <div className="space-y-2">
          <Label htmlFor="tsc-secret-key">
            {t('tenableSc.dialog.platform.secretKey', 'Secret key')} {!editing && required}
          </Label>
          <SecretField
            id="tsc-secret-key"
            value={value.secretKey}
            onChange={(e) => onChange({ secretKey: e.target.value })}
          />
        </div>
        {editing && (
          <p className="text-muted-foreground text-xs sm:col-span-2" data-testid="tsc-keys-stored">
            {t(
              'tenableSc.dialog.platform.keysStored',
              'Keys are stored. Enter new keys to replace them.'
            )}
          </p>
        )}
      </div>
      <div className="space-y-2">
        <Label htmlFor="tsc-repositories">
          {t('tenableSc.dialog.platform.repositories', 'Repositories')} {required}
        </Label>
        <Input
          id="tsc-repositories"
          inputMode="numeric"
          autoComplete="off"
          placeholder={example('1, 2')}
          value={value.repositories}
          onChange={(e) => onChange({ repositories: e.target.value })}
        />
        <p className="text-muted-foreground text-xs">
          {t(
            'tenableSc.dialog.platform.repositoriesHint',
            'The Tenable.sc repository ids to pull findings from, separated by commas.'
          )}
        </p>
      </div>
      <Collapsible open={moreOpen} onOpenChange={onMoreOpenChange}>
        <CollapsibleTrigger asChild>
          <Button variant="ghost" type="button" aria-expanded={moreOpen}>
            {t('tenableSc.dialog.platform.more', 'More options')}
            <ChevronDown className={moreOpen ? 'rotate-180' : undefined} aria-hidden />
          </Button>
        </CollapsibleTrigger>
        <CollapsibleContent className="space-y-4 pt-3">
          <div className="space-y-2">
            <Label htmlFor="tsc-ca">
              {t('tenableSc.dialog.platform.ca', 'CA certificate (optional)')}
            </Label>
            <Textarea
              id="tsc-ca"
              rows={4}
              spellCheck={false}
              placeholder={t(
                'tenableSc.dialog.platform.caPlaceholder',
                '-----BEGIN CERTIFICATE-----'
              )}
              value={value.caPem}
              onChange={(e) => onChange({ caPem: e.target.value })}
            />
            <p className="text-muted-foreground text-xs">
              {t(
                'tenableSc.dialog.platform.caHint',
                'Leave empty when Tenable.sc has a publicly trusted certificate.'
              )}
            </p>
          </div>
          <div className="flex items-center justify-between gap-3 rounded-lg border p-3">
            <div>
              <Label htmlFor="tsc-allow-scans">
                {t('tenableSc.dialog.platform.allowScans', 'Allow scans')}
              </Label>
              <p className="text-muted-foreground text-xs">
                {t(
                  'tenableSc.dialog.platform.allowScansHint',
                  'Let this connector launch Tenable.sc scans, only with the policies and repositories below.'
                )}
              </p>
            </div>
            <Switch
              id="tsc-allow-scans"
              checked={value.allowScans}
              onCheckedChange={(v) => onChange({ allowScans: v })}
            />
          </div>
          {value.allowScans && (
            <div className="space-y-3">
              <div className="space-y-2">
                <Label htmlFor="tsc-scan-policies">
                  {t('tenableSc.dialog.platform.scanPolicies', 'Scan policies')} {required}
                </Label>
                <Input
                  id="tsc-scan-policies"
                  inputMode="numeric"
                  autoComplete="off"
                  value={value.scanPolicies}
                  onChange={(e) => onChange({ scanPolicies: e.target.value })}
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="tsc-scan-repositories">
                  {t('tenableSc.dialog.platform.scanRepositories', 'Scan repositories')} {required}
                </Label>
                <Input
                  id="tsc-scan-repositories"
                  inputMode="numeric"
                  autoComplete="off"
                  value={value.scanRepositories}
                  onChange={(e) => onChange({ scanRepositories: e.target.value })}
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="tsc-scan-zones">
                  {t('tenableSc.dialog.platform.scanZones', 'Scan zones (optional)')}
                </Label>
                <Input
                  id="tsc-scan-zones"
                  inputMode="numeric"
                  autoComplete="off"
                  value={value.scanZones}
                  onChange={(e) => onChange({ scanZones: e.target.value })}
                />
                <p className="text-muted-foreground text-xs">
                  {t(
                    'tenableSc.dialog.platform.scanZonesHint',
                    'Tenable ids separated by commas. Empty or 0 means all zones.'
                  )}
                </p>
              </div>
            </div>
          )}
        </CollapsibleContent>
      </Collapsible>
    </div>
  )
}
