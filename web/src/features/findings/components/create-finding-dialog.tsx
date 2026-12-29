'use client'

import { useTranslation } from '@/context/i18n-provider'
import { getAssetTypeLabel } from '@/features/assets/lib/asset-type-icon'
import { useState, useMemo } from 'react'
import { useRouter } from 'next/navigation'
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
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectLabel,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
} from '@/components/ui/command'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { Loader2, Check, ChevronsUpDown, AlertCircle, Code, Globe, Box, Cloud } from 'lucide-react'
import { toast } from 'sonner'
import { getErrorMessage } from '@/lib/api/error-handler'
import {
  FieldError,
  fieldErrorProps,
  focusFirstInvalid,
} from '@/features/shared/components/forms/field-error'
import { cn } from '@/lib/utils'
import { useAssets } from '@/features/assets/hooks/use-assets'
import { useCreateFindingApi, invalidateFindingsCache } from '../api/use-findings-api'
import { useFindingSourcesApi, groupFindingSourcesByCategory } from '@/features/config/api'
import { SEVERITY_CONFIG } from '../types'
import type { Severity } from '@/features/shared/types'
import type { FindingSource } from '../types'
import { canonicalAssetType, resolveTypeName } from '@/features/asset-types/type-match'
import { useSearchQuery } from '@/hooks/use-search-query'

// Asset type names per field category, matched on the stored (type,
// sub-type) through the registry (RFC-042 §6.3.8). Order matters: a host
// that is a cloud compute instance or a function is `cloud`.
const CODE_ASSET_TYPES = ['repository']
const CLOUD_ASSET_TYPES = ['cloud_account', 'compute', 'serverless', 'storage']
const CONTAINER_ASSET_TYPES = ['container', 'kubernetes']
const NETWORK_ASSET_TYPES = [
  'application',
  'domain',
  'subdomain',
  'ip_address',
  'service',
  'host',
  'endpoint',
  'network',
]

const SEVERITY_OPTIONS = Object.entries(SEVERITY_CONFIG)
  .filter(([key]) => key !== 'none')
  .map(([value, config]) => ({
    value: value as Severity,
    label: config.label,
    color: config.textColor,
    bgColor: config.bgColor,
  }))

interface CreateFindingDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  onSuccess?: () => void
}

/** The API's limit on `message`, the short form a scanner finding carries. */
const MESSAGE_MAX = 2000

/**
 * The text fields of a finding a person adds: the title and description are
 * stored as the finding's own (listed, searched and shown like any other
 * finding); `message` is the short form, cut to the API's limit, while the
 * description keeps everything.
 */
export function manualFindingText(input: {
  title: string
  description: string
  locationContext?: string
}): { title: string; description: string; message: string } {
  const title = input.title.trim()
  const description = [input.description.trim(), input.locationContext?.trim()]
    .filter(Boolean)
    .join('\n\n')
  const message = [title, description].filter(Boolean).join('\n\n').slice(0, MESSAGE_MAX)
  return { title, description, message }
}

export function CreateFindingDialog({ open, onOpenChange, onSuccess }: CreateFindingDialogProps) {
  const { t } = useTranslation()
  const [assetId, setAssetId] = useState('')
  const [assetSearch, setAssetSearch] = useState('')
  const [assetPopoverOpen, setAssetPopoverOpen] = useState(false)
  const [source, setSource] = useState<FindingSource>('manual')
  const [severity, setSeverity] = useState<Severity | ''>('')
  const [title, setTitle] = useState('')
  const [errors, setErrors] = useState<{
    asset: string | null
    severity: string | null
    title: string | null
    description: string | null
  }>({ asset: null, severity: null, title: null, description: null })
  const assetField = fieldErrorProps('asset', errors.asset)
  const severityField = fieldErrorProps('severity', errors.severity)
  const titleField = fieldErrorProps('title', errors.title)
  const descriptionField = fieldErrorProps('description', errors.description)
  const [description, setDescription] = useState('')
  const [toolName, setToolName] = useState('Manual Entry')

  // Code-specific fields
  const [filePath, setFilePath] = useState('')
  const [startLine, setStartLine] = useState('')
  const [endLine, setEndLine] = useState('')
  const [snippet, setSnippet] = useState('')

  // Network-specific fields
  const [affectedUrl, setAffectedUrl] = useState('')

  // Container-specific fields
  const [imageName, setImageName] = useState('')

  // Cloud-specific fields
  const [resourceArn, setResourceArn] = useState('')

  const deferredAssetSearch = useSearchQuery(assetSearch).term

  // Fetch assets for selection
  const { assets, isLoading: assetsLoading } = useAssets({
    search: deferredAssetSearch,
    pageSize: 20,
    skip: !open,
  })

  // Fetch finding sources from API (dynamic configuration). The dialog stays
  // mounted on the findings page, so the catalog loads when it opens, not with
  // every page load (request budget, web/e2e/request-budget.json).
  const { data: findingSourcesData, isLoading: sourcesLoading } = useFindingSourcesApi(
    undefined,
    open
  )

  // Group sources by category for the select dropdown
  const sourceGroups = useMemo(() => {
    if (!findingSourcesData?.data) return []
    const grouped = groupFindingSourcesByCategory(findingSourcesData.data)
    return Array.from(grouped.entries()).map(([, group]) => ({
      label: group.label,
      sources: group.options,
    }))
  }, [findingSourcesData])

  const { trigger: createFinding, isMutating: isCreating } = useCreateFindingApi()
  const router = useRouter()

  const selectedAsset = assets.find((a) => a.id === assetId)

  // Determine which field category to show based on selected asset type
  const assetCategory = useMemo(() => {
    if (!selectedAsset) return null
    const ref = canonicalAssetType({
      type: selectedAsset.type,
      subType: selectedAsset.subType,
    })
    const any = (names: string[]) =>
      names.some((n) => {
        const want = resolveTypeName(n)
        // exact kind here: an unknown kind must not pull a host into `cloud`
        return want.type === ref.type && (!want.subType || want.subType === ref.subType)
      })
    if (any(CODE_ASSET_TYPES)) return 'code'
    if (any(CLOUD_ASSET_TYPES)) return 'cloud'
    if (any(CONTAINER_ASSET_TYPES)) return 'container'
    if (any(NETWORK_ASSET_TYPES)) return 'network'
    return 'other'
  }, [selectedAsset])

  const resetForm = () => {
    setAssetId('')
    setAssetSearch('')
    setSource('manual')
    setSeverity('')
    setTitle('')
    setDescription('')
    setToolName('Manual Entry')
    // Code fields
    setFilePath('')
    setStartLine('')
    setEndLine('')
    setSnippet('')
    // Network fields
    setAffectedUrl('')
    // Container fields
    setImageName('')
    // Cloud fields
    setResourceArn('')
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()

    // The button stays enabled: say what is missing under each field, focus the first.
    const next = {
      asset: assetId ? null : t('findings.createFinding.assetRequired', 'Please select an asset'),
      severity: severity
        ? null
        : t('findings.createFinding.severityRequired', 'Please choose a severity'),
      title: title.trim()
        ? null
        : t('findings.createFinding.titleRequired', 'Please enter a title'),
      description: description.trim()
        ? null
        : t('findings.createFinding.descriptionRequired', 'Please enter a description'),
    }
    setErrors(next)
    if (!severity || next.asset || next.title || next.description) {
      focusFirstInvalid(e.currentTarget as HTMLElement)
      return
    }

    try {
      // Type-specific location context has no column of its own: it is kept
      // in the description so nothing the person typed is dropped.
      const locationContext =
        assetCategory === 'network' && affectedUrl.trim()
          ? `Affected URL: ${affectedUrl.trim()}`
          : assetCategory === 'container' && imageName.trim()
            ? `Container Image: ${imageName.trim()}`
            : assetCategory === 'cloud' && resourceArn.trim()
              ? `Resource: ${resourceArn.trim()}`
              : ''

      const created = await createFinding({
        asset_id: assetId,
        source,
        severity,
        ...manualFindingText({ title, description, locationContext }),
        tool_name: toolName || 'Manual Entry',
        // Code fields
        file_path: filePath || undefined,
        start_line: startLine ? parseInt(startLine, 10) : undefined,
        end_line: endLine ? parseInt(endLine, 10) : undefined,
        snippet: snippet || undefined,
      })

      toast.success(t('findings.createFinding.created', 'Finding created'), {
        action: created?.id
          ? {
              label: t('findings.createFinding.open', 'Open'),
              onClick: () => router.push(`/findings/${created.id}`),
            }
          : undefined,
      })
      await invalidateFindingsCache()
      resetForm()
      onOpenChange(false)
      onSuccess?.()
    } catch (error) {
      toast.error(
        getErrorMessage(error, t('findings.createFinding.failed', 'Failed to create finding'))
      )
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t('findings.createFinding.title', 'Add finding')}</DialogTitle>
          <DialogDescription>
            {t(
              'findings.createFinding.description',
              'Manually create a security finding. Required fields are marked with *.'
            )}
          </DialogDescription>
        </DialogHeader>

        <DialogForm onSubmit={handleSubmit}>
          <DialogBody className="space-y-4">
            {/* Asset Selection */}
            <div className="space-y-2">
              <Label htmlFor="asset">{t('findings.createFinding.asset', 'Asset')} *</Label>
              <Popover open={assetPopoverOpen} onOpenChange={setAssetPopoverOpen}>
                <PopoverTrigger asChild>
                  <Button
                    id="asset"
                    {...assetField.control}
                    variant="outline"
                    role="combobox"
                    aria-expanded={assetPopoverOpen}
                    className="w-full justify-between font-normal"
                  >
                    {selectedAsset ? (
                      <span className="truncate">{selectedAsset.name}</span>
                    ) : (
                      <span className="text-muted-foreground">
                        {t('findings.createFinding.selectAsset', 'Select an asset...')}
                      </span>
                    )}
                    <ChevronsUpDown className="h-4 w-4 shrink-0 opacity-50" />
                  </Button>
                </PopoverTrigger>
                <PopoverContent className="w-[var(--radix-popover-trigger-width)] p-0">
                  <Command shouldFilter={false}>
                    <CommandInput
                      placeholder={t('findings.createFinding.searchAssets', 'Search assets...')}
                      value={assetSearch}
                      onValueChange={setAssetSearch}
                    />
                    <CommandList>
                      {assetsLoading && (
                        <div className="flex items-center justify-center py-4">
                          <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />
                        </div>
                      )}
                      {!assetsLoading && assets.length === 0 && (
                        <CommandEmpty>
                          {t('findings.createFinding.noAssets', 'No assets found.')}
                        </CommandEmpty>
                      )}
                      {!assetsLoading && assets.length > 0 && (
                        <CommandGroup>
                          {assets.map((asset) => (
                            <CommandItem
                              key={asset.id}
                              value={asset.id}
                              onSelect={() => {
                                setAssetId(asset.id)
                                setErrors((x) => ({ ...x, asset: null }))
                                setAssetPopoverOpen(false)
                              }}
                            >
                              <Check
                                className={cn(
                                  'me-2 h-4 w-4',
                                  assetId === asset.id ? 'opacity-100' : 'opacity-0'
                                )}
                              />
                              <div className="flex-1 min-w-0">
                                <p className="truncate font-medium">{asset.name}</p>
                                <p className="text-xs text-muted-foreground">
                                  {getAssetTypeLabel(asset.type, t)}
                                </p>
                              </div>
                            </CommandItem>
                          ))}
                        </CommandGroup>
                      )}
                    </CommandList>
                  </Command>
                </PopoverContent>
              </Popover>
              <FieldError {...assetField.message} />
            </div>

            {/* Source & Severity Row */}
            <div className="grid grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label htmlFor="source">{t('findings.createFinding.source', 'Source')} *</Label>
                <Select
                  value={source}
                  onValueChange={(v) => setSource(v as FindingSource)}
                  disabled={sourcesLoading}
                >
                  <SelectTrigger className="w-full">
                    {sourcesLoading ? (
                      <div className="flex items-center gap-2">
                        <Loader2 className="h-3 w-3 animate-spin" />
                        <span className="text-muted-foreground">
                          {t('findings.createFinding.loading', 'Loading...')}
                        </span>
                      </div>
                    ) : (
                      <SelectValue />
                    )}
                  </SelectTrigger>
                  <SelectContent>
                    {sourceGroups.map((group) => (
                      <SelectGroup key={group.label}>
                        <SelectLabel className="text-xs text-muted-foreground">
                          {group.label}
                        </SelectLabel>
                        {group.sources.map((opt) => (
                          <SelectItem key={opt.value} value={opt.value}>
                            {opt.label}
                          </SelectItem>
                        ))}
                      </SelectGroup>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-2">
                <Label htmlFor="severity">
                  {t('findings.createFinding.severity', 'Severity')} *
                </Label>
                <Select
                  value={severity}
                  onValueChange={(v) => {
                    setSeverity(v as Severity)
                    setErrors((x) => ({ ...x, severity: null }))
                  }}
                >
                  <SelectTrigger id="severity" {...severityField.control} className="w-full">
                    <SelectValue
                      placeholder={t('findings.createFinding.selectSeverity', 'Choose a severity')}
                    />
                  </SelectTrigger>
                  <SelectContent>
                    {SEVERITY_OPTIONS.map((opt) => (
                      <SelectItem key={opt.value} value={opt.value}>
                        <div className="flex items-center gap-2">
                          <div
                            className={cn('h-2 w-2 rounded-full', opt.bgColor.replace('/20', ''))}
                          />
                          {t(`severity.${opt.value}`, opt.label)}
                        </div>
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <FieldError {...severityField.message} />
              </div>
            </div>

            {/* Title */}
            <div className="space-y-2">
              <Label htmlFor="title">{t('findings.createFinding.titleLabel', 'Title')} *</Label>
              <Input
                id="title"
                placeholder={t(
                  'findings.createFinding.titlePlaceholder',
                  'e.g., SQL Injection in login form'
                )}
                value={title}
                onChange={(e) => {
                  setTitle(e.target.value)
                  setErrors((x) => ({ ...x, title: null }))
                }}
                {...titleField.control}
              />
              <FieldError {...titleField.message} />
            </div>

            {/* Description */}
            <div className="space-y-2">
              <Label htmlFor="description">
                {t('findings.createFinding.descriptionLabel', 'Description')} *
              </Label>
              <Textarea
                id="description"
                placeholder={t(
                  'findings.createFinding.descriptionPlaceholder',
                  'Describe the security finding...'
                )}
                value={description}
                onChange={(e) => {
                  setDescription(e.target.value)
                  setErrors((x) => ({ ...x, description: null }))
                }}
                rows={3}
                {...descriptionField.control}
              />
              <FieldError {...descriptionField.message} />
            </div>

            {/* Type-specific fields - shown based on selected asset type */}
            {selectedAsset && (
              <div className="space-y-4 rounded-lg border bg-muted/30 p-4">
                <div className="flex items-center gap-2 text-sm font-medium text-muted-foreground">
                  {assetCategory === 'code' && <Code className="h-4 w-4" />}
                  {assetCategory === 'network' && <Globe className="h-4 w-4" />}
                  {assetCategory === 'container' && <Box className="h-4 w-4" />}
                  {assetCategory === 'cloud' && <Cloud className="h-4 w-4" />}
                  <span>
                    {assetCategory === 'code' &&
                      t('findings.createFinding.codeLocation', 'Code Location')}
                    {assetCategory === 'network' &&
                      t('findings.createFinding.networkDetails', 'Network Details')}
                    {assetCategory === 'container' &&
                      t('findings.createFinding.containerDetails', 'Container Details')}
                    {assetCategory === 'cloud' &&
                      t('findings.createFinding.cloudResource', 'Cloud Resource')}
                    {assetCategory === 'other' &&
                      t('findings.createFinding.locationDetails', 'Location Details')}
                  </span>
                </div>

                {/* Code asset fields */}
                {assetCategory === 'code' && (
                  <>
                    <div className="space-y-2">
                      <Label htmlFor="filePath">
                        {t('findings.createFinding.filePath', 'File Path')}
                      </Label>
                      <Input
                        id="filePath"
                        placeholder={t(
                          'findings.createFinding.filePathPlaceholder',
                          'e.g., src/auth/login.ts'
                        )}
                        value={filePath}
                        onChange={(e) => setFilePath(e.target.value)}
                      />
                    </div>
                    <div className="grid grid-cols-2 gap-4">
                      <div className="space-y-2">
                        <Label htmlFor="startLine">
                          {t('findings.createFinding.startLine', 'Start line')}
                        </Label>
                        <Input
                          id="startLine"
                          type="number"
                          placeholder="42"
                          value={startLine}
                          onChange={(e) => setStartLine(e.target.value)}
                        />
                      </div>
                      <div className="space-y-2">
                        <Label htmlFor="endLine">
                          {t('findings.createFinding.endLine', 'End line')}
                        </Label>
                        <Input
                          id="endLine"
                          type="number"
                          placeholder="45"
                          value={endLine}
                          onChange={(e) => setEndLine(e.target.value)}
                        />
                      </div>
                    </div>
                    <div className="space-y-2">
                      <Label htmlFor="snippet">
                        {t('findings.createFinding.snippet', 'Code Snippet')}
                      </Label>
                      <Textarea
                        id="snippet"
                        placeholder={t(
                          'findings.createFinding.snippetPlaceholder',
                          'Paste the vulnerable code snippet...'
                        )}
                        value={snippet}
                        onChange={(e) => setSnippet(e.target.value)}
                        rows={3}
                        className="font-mono text-xs"
                      />
                    </div>
                  </>
                )}

                {/* Network asset fields */}
                {assetCategory === 'network' && (
                  <div className="space-y-2">
                    <Label htmlFor="affectedUrl">
                      {t('findings.createFinding.affectedUrl', 'Affected URL or endpoint')}
                    </Label>
                    <Input
                      id="affectedUrl"
                      placeholder={t(
                        'findings.createFinding.affectedUrlPlaceholder',
                        'e.g., /api/v1/users/login or https://example.com/page'
                      )}
                      value={affectedUrl}
                      onChange={(e) => setAffectedUrl(e.target.value)}
                    />
                  </div>
                )}

                {/* Container asset fields */}
                {assetCategory === 'container' && (
                  <div className="space-y-2">
                    <Label htmlFor="imageName">
                      {t('findings.createFinding.containerImage', 'Container Image')}
                    </Label>
                    <Input
                      id="imageName"
                      placeholder={t(
                        'findings.createFinding.containerImagePlaceholder',
                        'e.g., nginx:1.21-alpine'
                      )}
                      value={imageName}
                      onChange={(e) => setImageName(e.target.value)}
                    />
                  </div>
                )}

                {/* Cloud asset fields */}
                {assetCategory === 'cloud' && (
                  <div className="space-y-2">
                    <Label htmlFor="resourceArn">
                      {t('findings.createFinding.resourceArn', 'Resource ARN/ID')}
                    </Label>
                    <Input
                      id="resourceArn"
                      placeholder={t(
                        'findings.createFinding.resourceArnPlaceholder',
                        'e.g., arn:aws:s3:::my-bucket'
                      )}
                      value={resourceArn}
                      onChange={(e) => setResourceArn(e.target.value)}
                    />
                  </div>
                )}

                {/* Other asset types - generic file path */}
                {assetCategory === 'other' && (
                  <div className="grid grid-cols-3 gap-4">
                    <div className="col-span-2 space-y-2">
                      <Label htmlFor="filePath">
                        {t('findings.createFinding.resourcePath', 'File/Resource Path')}
                      </Label>
                      <Input
                        id="filePath"
                        placeholder={t(
                          'findings.createFinding.resourcePathPlaceholder',
                          'e.g., /etc/config.yaml'
                        )}
                        value={filePath}
                        onChange={(e) => setFilePath(e.target.value)}
                      />
                    </div>
                    <div className="space-y-2">
                      <Label htmlFor="startLine">{t('findings.createFinding.line', 'Line')}</Label>
                      <Input
                        id="startLine"
                        type="number"
                        placeholder="42"
                        value={startLine}
                        onChange={(e) => setStartLine(e.target.value)}
                      />
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* Tool Name */}
            <div className="space-y-2">
              <Label htmlFor="toolName">
                {t('findings.createFinding.toolName', 'Tool or scanner name')}
              </Label>
              <Input
                id="toolName"
                placeholder={t('findings.createFinding.toolNamePlaceholder', 'e.g., Manual Review')}
                value={toolName}
                onChange={(e) => setToolName(e.target.value)}
              />
            </div>

            {/* Info Banner */}
            <div className="flex items-start gap-2 rounded-lg border bg-muted/50 p-3 text-sm">
              <AlertCircle className="h-4 w-4 text-muted-foreground mt-0.5 shrink-0" />
              <p className="text-muted-foreground">
                {t('findings.createFinding.bannerPre', 'The finding will be created with status')}{' '}
                <strong>{t('findings.status.new', 'New')}</strong>{' '}
                {t('findings.createFinding.bannerPost', 'and can be triaged later.')}
              </p>
            </div>
          </DialogBody>

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => onOpenChange(false)}
              disabled={isCreating}
            >
              {t('common.cancel', 'Cancel')}
            </Button>
            <Button type="submit" disabled={isCreating}>
              {isCreating && <Loader2 className="h-4 w-4 animate-spin" />}
              {t('findings.createFinding.submit', 'Create finding')}
            </Button>
          </DialogFooter>
        </DialogForm>
      </DialogContent>
    </Dialog>
  )
}
