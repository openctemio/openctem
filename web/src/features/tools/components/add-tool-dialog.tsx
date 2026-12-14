'use client'

import { useState, useEffect } from 'react'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { toast } from 'sonner'
import { Loader2, Plus, X, ChevronDown, ChevronRight, Terminal, Tag } from 'lucide-react'
import type { Tool } from '@/lib/api/tool-types'

import { Button } from '@/components/ui/button'
import { IconButton } from '@/components/ui/icon-button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogForm,
  DialogBody,
} from '@/components/ui/dialog'
import {
  Form,
  FormControl,
  FormDescription,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from '@/components/ui/form'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Badge } from '@/components/ui/badge'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'

import {
  useCreateCustomTool,
  useUpdateCustomTool,
  invalidateToolsCache,
} from '@/lib/api/tool-hooks'
import { useAllToolCategories, getCategoryNameById } from '@/lib/api/tool-category-hooks'
import {
  createToolSchema,
  type CreateToolFormData,
  CATEGORY_OPTIONS,
  INSTALL_METHOD_OPTIONS,
} from '../schemas/tool-schema'
import { ToolCategoryIcon } from './tool-category-icon'
import { useTranslation } from '@/context/i18n-provider'
import { useExamplePlaceholder } from '@/features/shared/lib/example-placeholder'

interface AddToolDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  onSuccess?: () => void
  /** Tool to edit - if provided, dialog is in edit mode */
  tool?: Tool | null
}

export function AddToolDialog({ open, onOpenChange, onSuccess, tool }: AddToolDialogProps) {
  const { t } = useTranslation()
  const example = useExamplePlaceholder()
  const [tagInput, setTagInput] = useState('')
  const [capabilityInput, setCapabilityInput] = useState('')
  const [targetInput, setTargetInput] = useState('')
  const [formatInput, setFormatInput] = useState('')
  const [commandsOpen, setCommandsOpen] = useState(false)
  const [metadataOpen, setMetadataOpen] = useState(false)

  const isEditMode = !!tool

  const { trigger: createTool, isMutating: isCreating } = useCreateCustomTool()
  const { trigger: updateTool, isMutating: isUpdating } = useUpdateCustomTool(tool?.id || '')
  const { data: categoriesData } = useAllToolCategories()

  const isMutating = isCreating || isUpdating

  const form = useForm<CreateToolFormData>({
    resolver: zodResolver(createToolSchema),
    defaultValues: {
      name: '',
      display_name: '',
      description: '',
      category: undefined,
      install_method: undefined,
      install_cmd: '',
      update_cmd: '',
      version_cmd: '',
      version_regex: '',
      min_version: '',
      docs_url: '',
      github_url: '',
      logo_url: '',
      capabilities: [],
      supported_targets: [],
      output_formats: [],
      tags: [],
    },
  })

  // Populate form when editing
  useEffect(() => {
    if (tool && open) {
      // Look up category name from category_id
      const categoryName = getCategoryNameById(categoriesData?.items, tool.category_id)
      form.reset({
        name: tool.name,
        display_name: tool.display_name,
        description: tool.description || '',
        category: categoryName as (typeof CATEGORY_OPTIONS)[number]['value'] | undefined,
        install_method: tool.install_method,
        install_cmd: tool.install_cmd || '',
        update_cmd: tool.update_cmd || '',
        version_cmd: tool.version_cmd || '',
        version_regex: tool.version_regex || '',
        min_version: tool.min_version || '',
        docs_url: tool.docs_url || '',
        github_url: tool.github_url || '',
        logo_url: tool.logo_url || '',
        capabilities: tool.capabilities || [],
        supported_targets: tool.supported_targets || [],
        output_formats: tool.output_formats || [],
        tags: tool.tags || [],
      })
      // Expand sections if they have data
      if (tool.install_cmd || tool.update_cmd || tool.version_cmd) {
        setCommandsOpen(true)
      }
      if (
        (tool.capabilities?.length ?? 0) > 0 ||
        (tool.supported_targets?.length ?? 0) > 0 ||
        (tool.output_formats?.length ?? 0) > 0 ||
        (tool.tags?.length ?? 0) > 0 ||
        tool.docs_url ||
        tool.github_url ||
        tool.logo_url
      ) {
        setMetadataOpen(true)
      }
    }
  }, [tool, open, form, categoriesData])

  const handleSubmit = async (data: CreateToolFormData) => {
    try {
      // The form works in category *names* (CATEGORY_OPTIONS values), but the
      // backend Create/UpdateToolRequest only accepts `category_id` (a UUID FK).
      // Previously we sent `category: <name>`, which has no DTO field and was
      // silently dropped — every tool ended up with category_id=null. Resolve
      // the selected name back to its id here.
      const categoryId = data.category
        ? categoriesData?.items?.find((c) => c.name === data.category)?.id
        : undefined
      const payload = {
        name: data.name,
        display_name: data.display_name || data.name,
        description: data.description || undefined,
        category_id: categoryId,
        install_method: data.install_method,
        install_cmd: data.install_cmd || undefined,
        update_cmd: data.update_cmd || undefined,
        version_cmd: data.version_cmd || undefined,
        version_regex: data.version_regex || undefined,
        min_version: data.min_version || '',
        docs_url: data.docs_url || undefined,
        github_url: data.github_url || undefined,
        logo_url: data.logo_url || undefined,
        capabilities: data.capabilities,
        supported_targets: data.supported_targets,
        output_formats: data.output_formats,
        tags: data.tags,
      }

      if (isEditMode) {
        await updateTool(payload)
        toast.success(
          t('scans.tools.form.updated', 'Tool "{name}" updated', {
            name: data.display_name || data.name,
          })
        )
      } else {
        await createTool(payload)
        toast.success(
          t('scans.tools.form.created', 'Tool "{name}" created', {
            name: data.display_name || data.name,
          })
        )
      }

      await invalidateToolsCache()
      form.reset()
      setCommandsOpen(false)
      setMetadataOpen(false)
      onOpenChange(false)
      onSuccess?.()
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : isEditMode
            ? t('scans.tools.form.updateFailed', 'Failed to update tool')
            : t('scans.tools.form.createFailed', 'Failed to create tool')
      )
    }
  }

  const addArrayItem = (
    fieldName: 'tags' | 'capabilities' | 'supported_targets' | 'output_formats',
    value: string,
    setter: (v: string) => void
  ) => {
    const currentValue = form.getValues(fieldName) || []
    if (value.trim() && !currentValue.includes(value.trim())) {
      form.setValue(fieldName, [...currentValue, value.trim()])
    }
    setter('')
  }

  const removeArrayItem = (
    fieldName: 'tags' | 'capabilities' | 'supported_targets' | 'output_formats',
    item: string
  ) => {
    const currentValue = form.getValues(fieldName) || []
    form.setValue(
      fieldName,
      currentValue.filter((v) => v !== item)
    )
  }

  const handleOpenChange = (newOpen: boolean) => {
    if (!newOpen) {
      form.reset()
      setCommandsOpen(false)
      setMetadataOpen(false)
    }
    onOpenChange(newOpen)
  }

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            {isEditMode
              ? t('scans.tools.form.editTitle', 'Edit tool')
              : t('scans.tools.form.addTitle', 'Add custom tool')}
          </DialogTitle>
          <DialogDescription>
            {isEditMode
              ? t('scans.tools.form.editDescription', 'Update the tool configuration.')
              : t('scans.tools.form.addDescription', 'Register a new security tool for your team.')}
          </DialogDescription>
        </DialogHeader>

        <Form {...form}>
          <DialogForm onSubmit={form.handleSubmit(handleSubmit)}>
            <DialogBody>
              <div className="space-y-5">
                {/* Required Fields Section */}
                <div className="space-y-4">
                  <div className="grid grid-cols-2 gap-3">
                    <FormField
                      control={form.control}
                      name="name"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>{t('scans.tools.form.name', 'Name *')}</FormLabel>
                          <FormControl>
                            <Input
                              {...field}
                              placeholder={example('semgrep')}
                              className="font-mono"
                            />
                          </FormControl>
                          <FormMessage />
                        </FormItem>
                      )}
                    />

                    <FormField
                      control={form.control}
                      name="display_name"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>
                            {t('scans.tools.form.displayName', 'Display name *')}
                          </FormLabel>
                          <FormControl>
                            <Input {...field} placeholder={example('Semgrep')} />
                          </FormControl>
                          <FormMessage />
                        </FormItem>
                      )}
                    />
                  </div>

                  <div className="grid grid-cols-2 gap-3">
                    <FormField
                      control={form.control}
                      name="category"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>{t('scans.tools.form.category', 'Category *')}</FormLabel>
                          <Select onValueChange={field.onChange} defaultValue={field.value}>
                            <FormControl>
                              <SelectTrigger>
                                <SelectValue
                                  placeholder={t(
                                    'scans.tools.form.selectCategory',
                                    'Select category'
                                  )}
                                />
                              </SelectTrigger>
                            </FormControl>
                            <SelectContent>
                              {CATEGORY_OPTIONS.map((option) => (
                                <SelectItem key={option.value} value={option.value}>
                                  <div className="flex items-center gap-2">
                                    <ToolCategoryIcon category={option.value} className="h-4 w-4" />
                                    <span>{option.label}</span>
                                  </div>
                                </SelectItem>
                              ))}
                            </SelectContent>
                          </Select>
                          <FormMessage />
                        </FormItem>
                      )}
                    />

                    <FormField
                      control={form.control}
                      name="install_method"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>
                            {t('scans.tools.form.installMethod', 'Install method *')}
                          </FormLabel>
                          <Select onValueChange={field.onChange} defaultValue={field.value}>
                            <FormControl>
                              <SelectTrigger>
                                <SelectValue
                                  placeholder={t('scans.tools.form.selectMethod', 'Select method')}
                                />
                              </SelectTrigger>
                            </FormControl>
                            <SelectContent>
                              {INSTALL_METHOD_OPTIONS.map((option) => (
                                <SelectItem key={option.value} value={option.value}>
                                  {option.label}
                                </SelectItem>
                              ))}
                            </SelectContent>
                          </Select>
                          <FormMessage />
                        </FormItem>
                      )}
                    />
                  </div>

                  <FormField
                    control={form.control}
                    name="description"
                    render={({ field }) => (
                      <FormItem>
                        <FormLabel>{t('scans.tools.form.description', 'Description')}</FormLabel>
                        <FormControl>
                          <Textarea
                            {...field}
                            placeholder={t(
                              'scans.tools.form.descriptionPlaceholder',
                              'Brief description of what this tool does...'
                            )}
                            rows={2}
                            className="resize-none"
                          />
                        </FormControl>
                        <FormMessage />
                      </FormItem>
                    )}
                  />

                  <div className="grid grid-cols-2 gap-3">
                    <FormField
                      control={form.control}
                      name="github_url"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>{t('scans.tools.form.githubUrl', 'GitHub URL')}</FormLabel>
                          <FormControl>
                            <Input
                              {...field}
                              type="url"
                              placeholder={example('https://github.com/...')}
                            />
                          </FormControl>
                          <FormMessage />
                        </FormItem>
                      )}
                    />

                    <FormField
                      control={form.control}
                      name="docs_url"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>{t('scans.tools.form.docsUrl', 'Docs URL')}</FormLabel>
                          <FormControl>
                            <Input
                              {...field}
                              type="url"
                              placeholder={example('https://docs.example.com')}
                            />
                          </FormControl>
                          <FormMessage />
                        </FormItem>
                      )}
                    />
                  </div>
                </div>

                {/* Commands Section - Collapsible */}
                <Collapsible open={commandsOpen} onOpenChange={setCommandsOpen}>
                  <CollapsibleTrigger asChild>
                    <Button
                      variant="ghost"
                      type="button"
                      className="w-full justify-between px-3 py-2 h-auto font-medium text-sm hover:bg-muted/50"
                    >
                      <div className="flex items-center gap-2">
                        <Terminal className="h-4 w-4 text-muted-foreground" />
                        <span>{t('scans.tools.form.commands', 'Commands')}</span>
                        <span className="text-xs text-muted-foreground font-normal">
                          {t('scans.tools.form.optional', '(optional)')}
                        </span>
                      </div>
                      {commandsOpen ? (
                        <ChevronDown className="h-4 w-4" />
                      ) : (
                        <ChevronRight className="h-4 w-4" />
                      )}
                    </Button>
                  </CollapsibleTrigger>
                  <CollapsibleContent className="space-y-3 pt-3">
                    <FormField
                      control={form.control}
                      name="install_cmd"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>
                            {t('scans.tools.form.installCommand', 'Install command')}
                          </FormLabel>
                          <FormControl>
                            <Input
                              {...field}
                              // i18n-ok: example command
                              placeholder={example('go install github.com/example/tool@latest')}
                              className="font-mono text-sm"
                            />
                          </FormControl>
                          <FormMessage />
                        </FormItem>
                      )}
                    />

                    <FormField
                      control={form.control}
                      name="update_cmd"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>
                            {t('scans.tools.form.updateCommand', 'Update command')}
                          </FormLabel>
                          <FormControl>
                            <Input
                              {...field}
                              // i18n-ok: example command
                              placeholder={example('go install github.com/example/tool@latest')}
                              className="font-mono text-sm"
                            />
                          </FormControl>
                          <FormMessage />
                        </FormItem>
                      )}
                    />

                    <div className="grid grid-cols-2 gap-3">
                      <FormField
                        control={form.control}
                        name="version_cmd"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>
                              {t('scans.tools.form.versionCommand', 'Version command')}
                            </FormLabel>
                            <FormControl>
                              <Input
                                {...field}
                                // i18n-ok: example command
                                placeholder={example('tool --version')}
                                className="font-mono text-sm"
                              />
                            </FormControl>
                            <FormMessage />
                          </FormItem>
                        )}
                      />

                      <FormField
                        control={form.control}
                        name="version_regex"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>
                              {t('scans.tools.form.versionRegex', 'Version regex')}
                            </FormLabel>
                            <FormControl>
                              <Input
                                {...field}
                                placeholder={example('v?(\\d+\\.\\d+\\.\\d+)')}
                                className="font-mono text-sm"
                              />
                            </FormControl>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                    </div>

                    <FormField
                      control={form.control}
                      name="min_version"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>
                            {t('scans.tools.form.minVersion', 'Minimum version')}
                          </FormLabel>
                          <FormControl>
                            <Input
                              {...field}
                              placeholder={example('3.2.0')}
                              className="font-mono text-sm"
                            />
                          </FormControl>
                          <FormDescription>
                            {t(
                              'scans.tools.form.minVersionHint',
                              'When every online sensor runs an older version, the tool shows as outdated. Scans still run.'
                            )}
                          </FormDescription>
                          <FormMessage />
                        </FormItem>
                      )}
                    />
                  </CollapsibleContent>
                </Collapsible>

                {/* Metadata Section - Collapsible */}
                <Collapsible open={metadataOpen} onOpenChange={setMetadataOpen}>
                  <CollapsibleTrigger asChild>
                    <Button
                      variant="ghost"
                      type="button"
                      className="w-full justify-between px-3 py-2 h-auto font-medium text-sm hover:bg-muted/50"
                    >
                      <div className="flex items-center gap-2">
                        <Tag className="h-4 w-4 text-muted-foreground" />
                        <span>{t('scans.tools.form.metadata', 'Metadata')}</span>
                        <span className="text-xs text-muted-foreground font-normal">
                          {t('scans.tools.form.optional', '(optional)')}
                        </span>
                      </div>
                      {metadataOpen ? (
                        <ChevronDown className="h-4 w-4" />
                      ) : (
                        <ChevronRight className="h-4 w-4" />
                      )}
                    </Button>
                  </CollapsibleTrigger>
                  <CollapsibleContent className="space-y-4 pt-3">
                    {/* Tags */}
                    <div>
                      <FormLabel className="text-sm">
                        {t('scans.tools.form.tags', 'Tags')}
                      </FormLabel>
                      <div className="mt-1.5 flex gap-2">
                        <Input
                          value={tagInput}
                          onChange={(e) => setTagInput(e.target.value)}
                          placeholder={t('scans.tools.form.addTag', 'Add tag...')}
                          className="flex-1"
                          onKeyDown={(e) => {
                            if (e.key === 'Enter') {
                              e.preventDefault()
                              addArrayItem('tags', tagInput, setTagInput)
                            }
                          }}
                        />
                        <IconButton
                          label={t('common.add', 'Add')}
                          type="button"
                          variant="outline"
                          onClick={() => addArrayItem('tags', tagInput, setTagInput)}
                        >
                          <Plus className="h-4 w-4" />
                        </IconButton>
                      </div>
                      {(form.watch('tags')?.length ?? 0) > 0 && (
                        <div className="mt-2 flex flex-wrap gap-1">
                          {form.watch('tags')?.map((tag) => (
                            <Badge key={tag} variant="secondary" className="gap-1 text-xs">
                              {tag}
                              <button
                                aria-label={t('common.removeNamed', 'Remove {name}', { name: tag })}
                                type="button"
                                onClick={() => removeArrayItem('tags', tag)}
                                className="hover:text-destructive"
                              >
                                <X className="h-3 w-3" />
                              </button>
                            </Badge>
                          ))}
                        </div>
                      )}
                    </div>

                    {/* Capabilities */}
                    <div>
                      <FormLabel className="text-sm">
                        {t('scans.tools.form.capabilities', 'Capabilities')}
                      </FormLabel>
                      <div className="mt-1.5 flex gap-2">
                        <Input
                          value={capabilityInput}
                          onChange={(e) => setCapabilityInput(e.target.value)}
                          placeholder={t('scans.tools.form.addCapability', 'Add capability...')}
                          className="flex-1"
                          onKeyDown={(e) => {
                            if (e.key === 'Enter') {
                              e.preventDefault()
                              addArrayItem('capabilities', capabilityInput, setCapabilityInput)
                            }
                          }}
                        />
                        <IconButton
                          label={t('common.add', 'Add')}
                          type="button"
                          variant="outline"
                          onClick={() =>
                            addArrayItem('capabilities', capabilityInput, setCapabilityInput)
                          }
                        >
                          <Plus className="h-4 w-4" />
                        </IconButton>
                      </div>
                      {(form.watch('capabilities')?.length ?? 0) > 0 && (
                        <div className="mt-2 flex flex-wrap gap-1">
                          {form.watch('capabilities')?.map((cap) => (
                            <Badge key={cap} variant="outline" className="gap-1 text-xs">
                              {cap}
                              <button
                                aria-label={t('common.removeNamed', 'Remove {name}', { name: cap })}
                                type="button"
                                onClick={() => removeArrayItem('capabilities', cap)}
                                className="hover:text-destructive"
                              >
                                <X className="h-3 w-3" />
                              </button>
                            </Badge>
                          ))}
                        </div>
                      )}
                    </div>

                    {/* Supported Targets */}
                    <div>
                      <FormLabel className="text-sm">
                        {t('scans.tools.form.supportedTargets', 'Supported targets')}
                      </FormLabel>
                      <div className="mt-1.5 flex gap-2">
                        <Input
                          value={targetInput}
                          onChange={(e) => setTargetInput(e.target.value)}
                          placeholder={t(
                            'scans.tools.form.targetsPlaceholder',
                            'e.g., python, javascript'
                          )}
                          className="flex-1"
                          onKeyDown={(e) => {
                            if (e.key === 'Enter') {
                              e.preventDefault()
                              addArrayItem('supported_targets', targetInput, setTargetInput)
                            }
                          }}
                        />
                        <IconButton
                          label={t('common.add', 'Add')}
                          type="button"
                          variant="outline"
                          onClick={() =>
                            addArrayItem('supported_targets', targetInput, setTargetInput)
                          }
                        >
                          <Plus className="h-4 w-4" />
                        </IconButton>
                      </div>
                      {(form.watch('supported_targets')?.length ?? 0) > 0 && (
                        <div className="mt-2 flex flex-wrap gap-1">
                          {form.watch('supported_targets')?.map((target) => (
                            <Badge key={target} variant="outline" className="gap-1 text-xs">
                              {target}
                              <button
                                aria-label={t('common.removeNamed', 'Remove {name}', {
                                  name: target,
                                })}
                                type="button"
                                onClick={() => removeArrayItem('supported_targets', target)}
                                className="hover:text-destructive"
                              >
                                <X className="h-3 w-3" />
                              </button>
                            </Badge>
                          ))}
                        </div>
                      )}
                    </div>

                    {/* Output Formats */}
                    <div>
                      <FormLabel className="text-sm">
                        {t('scans.tools.form.outputFormats', 'Output formats')}
                      </FormLabel>
                      <div className="mt-1.5 flex gap-2">
                        <Input
                          value={formatInput}
                          onChange={(e) => setFormatInput(e.target.value)}
                          placeholder={t(
                            'scans.tools.form.formatsPlaceholder',
                            'e.g., json, sarif'
                          )}
                          className="flex-1"
                          onKeyDown={(e) => {
                            if (e.key === 'Enter') {
                              e.preventDefault()
                              addArrayItem('output_formats', formatInput, setFormatInput)
                            }
                          }}
                        />
                        <IconButton
                          label={t('common.add', 'Add')}
                          type="button"
                          variant="outline"
                          onClick={() =>
                            addArrayItem('output_formats', formatInput, setFormatInput)
                          }
                        >
                          <Plus className="h-4 w-4" />
                        </IconButton>
                      </div>
                      {(form.watch('output_formats')?.length ?? 0) > 0 && (
                        <div className="mt-2 flex flex-wrap gap-1">
                          {form.watch('output_formats')?.map((format) => (
                            <Badge key={format} variant="outline" className="gap-1 text-xs">
                              {format}
                              <button
                                aria-label={t('common.removeNamed', 'Remove {name}', {
                                  name: format,
                                })}
                                type="button"
                                onClick={() => removeArrayItem('output_formats', format)}
                                className="hover:text-destructive"
                              >
                                <X className="h-3 w-3" />
                              </button>
                            </Badge>
                          ))}
                        </div>
                      )}
                    </div>

                    {/* Logo URL */}
                    <FormField
                      control={form.control}
                      name="logo_url"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>{t('scans.tools.form.logoUrl', 'Logo URL')}</FormLabel>
                          <FormControl>
                            <Input
                              {...field}
                              type="url"
                              placeholder={example('https://example.com/logo.png')}
                            />
                          </FormControl>
                          <FormMessage />
                        </FormItem>
                      )}
                    />
                  </CollapsibleContent>
                </Collapsible>
              </div>
            </DialogBody>

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => handleOpenChange(false)}
                disabled={isMutating}
              >
                {t('common.cancel', 'Cancel')}
              </Button>
              <Button type="submit" disabled={isMutating}>
                {isMutating && <Loader2 className="h-4 w-4 animate-spin" />}
                {isEditMode
                  ? t('scans.tools.form.update', 'Update tool')
                  : t('scans.tools.form.create', 'Create tool')}
              </Button>
            </DialogFooter>
          </DialogForm>
        </Form>
      </DialogContent>
    </Dialog>
  )
}
