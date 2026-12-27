'use client'

import { useTranslation } from '@/context/i18n-provider'
import { useBrand } from '@/context/brand-provider'
import { useEffect, useState } from 'react'
import { put } from '@/lib/api/client'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { z } from 'zod'
import { enabledEventTypesSchema, enabledSeveritiesSchema } from '../lib/notification-filters'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogBody,
  DialogFooter,
  DialogForm,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import { toast } from 'sonner'
import {
  Loader2,
  Bell,
  MessageSquare,
  Send,
  Webhook,
  ChevronDown,
  Settings2,
  Mail,
} from 'lucide-react'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import type { Integration } from '@/features/integrations'
import {
  ALL_NOTIFICATION_SEVERITIES,
  DEFAULT_ENABLED_SEVERITIES,
  type NotificationSeverity,
} from '@/features/integrations/types/integration.types'
import { useTenantEventTypes } from '@/features/integrations/api/use-event-types'
import { EventTypeSelector } from './event-type-selector'
import { cn } from '@/lib/utils'
import { DETAIL_LEVELS, detailLevelOf } from '../lib/message-template'
import { ChannelMessageSettings } from './channel-message-settings'
import { TemplateIssueNote } from './template-issue-note'
import { ChannelGroupingSettings, DEFAULT_GROUPING } from './channel-grouping-settings'
import { SEVERITY_TEXT_COLORS, type SeverityLevel } from '@/lib/severity-colors'
import { getErrorMessage } from '@/lib/api/error-handler'
import { SecretField } from '@/features/shared/components/secret-field'

// Template presets for different use cases

const formSchema = z.object({
  name: z.string().min(1, 'Name is required').max(100),
  description: z.string().max(500).optional(),
  credentials: z.string().optional(),
  channel_id: z.string().optional(),
  channel_name: z.string().optional(),
  // Severity filters (dynamic JSONB array)
  enabled_severities: enabledSeveritiesSchema,
  // Event type filters (dynamic JSONB array)
  enabled_event_types: enabledEventTypesSchema,
  // Advanced settings
  message_template: z.string().max(2000).optional(),
  detail_level: z.enum(DETAIL_LEVELS),
  group_similar: z.boolean(),
  group_window_minutes: z.number().int().min(1).max(60),
  urgent_at_once: z.boolean(),
  // Email-specific fields
  smtp_host: z.string().optional(),
  smtp_port: z.number().optional(),
  smtp_username: z.string().optional(),
  smtp_password: z.string().optional(),
  from_email: z.string().email().optional().or(z.literal('')),
  from_name: z.string().optional(),
  to_emails: z.string().optional(),
  use_tls: z.boolean().optional(),
  use_starttls: z.boolean().optional(),
  org_mail: z.boolean().optional(),
})

type FormValues = z.infer<typeof formSchema>

interface EditNotificationDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  integration: Integration
  onSuccess?: () => Promise<void>
}

const PROVIDER_CONFIG: Record<
  string,
  { icon: typeof Bell; color: string; bgColor: string; credentialLabel: string }
> = {
  slack: {
    icon: MessageSquare,
    color: 'text-[#4A154B]',
    bgColor: 'bg-[#4A154B]/10',
    credentialLabel: 'Webhook URL',
  },
  teams: {
    icon: MessageSquare,
    color: 'text-[#6264A7]',
    bgColor: 'bg-[#6264A7]/10',
    credentialLabel: 'Webhook URL',
  },
  telegram: {
    icon: Send,
    color: 'text-[#0088cc]',
    bgColor: 'bg-[#0088cc]/10',
    credentialLabel: 'Bot Token',
  },
  email: {
    icon: Mail,
    color: 'text-muted-foreground',
    bgColor: 'bg-muted',
    credentialLabel: 'SMTP Password',
  },
  webhook: {
    icon: Webhook,
    color: 'text-muted-foreground',
    bgColor: 'bg-muted',
    credentialLabel: 'Webhook URL',
  },
}

const PROVIDER_LABELS: Record<string, string> = {
  slack: 'Slack',
  teams: 'Microsoft Teams',
  telegram: 'Telegram',
  email: 'Email (SMTP)',
  webhook: 'Custom Webhook',
}

export function EditNotificationDialog({
  open,
  onOpenChange,
  integration,
  onSuccess,
}: EditNotificationDialogProps) {
  const { t } = useTranslation()
  const brand = useBrand()
  const ext = integration.notification_extension
  const providerConfig = PROVIDER_CONFIG[integration.provider] || PROVIDER_CONFIG.webhook
  const [advancedOpen, setAdvancedOpen] = useState(false)

  // The event-type catalog comes from the API, module-filtered for this tenant.
  // Only fetched once the dialog is open.
  const {
    eventTypes: availableEventTypes,
    categories: eventCategories,
    defaultEnabled: defaultEventTypes,
    isLoading: eventTypesLoading,
    error: eventTypesError,
  } = useTenantEventTypes(open)

  const {
    register,
    handleSubmit,
    watch,
    setValue,
    reset,
    formState: { errors, isSubmitting },
  } = useForm<FormValues>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      name: integration.name,
      description: integration.description || '',
      credentials: '',
      channel_id: ext?.channel_id || '',
      channel_name: ext?.channel_name || '',
      // Severity defaults
      enabled_severities: ext?.enabled_severities ?? [...DEFAULT_ENABLED_SEVERITIES],
      // Event type defaults - will be updated by useEffect with module-filtered defaults
      enabled_event_types: ext?.enabled_event_types ?? [],
      // Advanced settings
      message_template: ext?.message_template || '',
      detail_level: detailLevelOf(ext?.detail_level),
      group_similar: ext?.group_similar ?? DEFAULT_GROUPING.group_similar,
      group_window_minutes: ext?.group_window_minutes ?? DEFAULT_GROUPING.group_window_minutes,
      urgent_at_once: ext?.urgent_at_once ?? DEFAULT_GROUPING.urgent_at_once,
      // Email defaults (leave empty - user must re-enter for security)
      smtp_host: '',
      smtp_port: 587,
      smtp_username: '',
      smtp_password: '',
      from_email: '',
      from_name: brand.name,
      to_emails: '',
      use_tls: false,
      use_starttls: true,
      org_mail: false,
    },
  })

  // Reset form when integration changes
  useEffect(() => {
    if (open) {
      // Get metadata from integration (non-sensitive config is now stored here)
      const metadata = integration.metadata || {}

      reset({
        name: integration.name,
        description: integration.description || '',
        credentials: '',
        // Read chat_id and channel_name from metadata (new location)
        channel_id: (metadata.chat_id as string) || '',
        channel_name: (metadata.channel_name as string) || '',
        // Severity defaults
        enabled_severities: ext?.enabled_severities ?? [...DEFAULT_ENABLED_SEVERITIES],
        // Event type defaults - use filtered defaults based on enabled modules
        enabled_event_types: ext?.enabled_event_types ?? defaultEventTypes,
        // Advanced settings
        message_template: ext?.message_template || '',
        detail_level: detailLevelOf(ext?.detail_level),
        group_similar: ext?.group_similar ?? DEFAULT_GROUPING.group_similar,
        group_window_minutes: ext?.group_window_minutes ?? DEFAULT_GROUPING.group_window_minutes,
        urgent_at_once: ext?.urgent_at_once ?? DEFAULT_GROUPING.urgent_at_once,
        // Email config from metadata (non-sensitive fields)
        smtp_host: (metadata.smtp_host as string) || '',
        smtp_port: (metadata.smtp_port as number) || 587,
        smtp_username: '', // Sensitive - leave empty
        smtp_password: '', // Sensitive - leave empty
        from_email: (metadata.from_email as string) || '',
        from_name: (metadata.from_name as string) || brand.name,
        to_emails: Array.isArray(metadata.to_emails)
          ? (metadata.to_emails as string[]).join(', ')
          : '',
        use_tls: (metadata.use_tls as boolean) || false,
        use_starttls: (metadata.use_starttls as boolean) ?? true,
        org_mail: metadata.org_mail === true,
      })
      // Open advanced section if any advanced settings are configured
      setAdvancedOpen(
        !!(ext?.message_template || ext?.message_template_issue || ext?.group_similar === false)
      )
    }
  }, [open, integration, ext, reset, defaultEventTypes, brand.name])

  // A closed dialog keeps no secret; a failed save leaves it open.
  useEffect(() => {
    if (open) return
    setValue('credentials', '')
    setValue('smtp_password', '')
  }, [open, setValue])

  const handleClose = () => {
    onOpenChange(false)
  }

  const onSubmit = async (data: FormValues) => {
    try {
      // Build credentials based on provider
      let credentials: string | undefined = data.credentials || undefined

      // For email provider, build JSON credentials only if any email field is filled
      if (integration.provider === 'email') {
        const hasEmailChanges =
          data.smtp_host ||
          data.smtp_username ||
          data.smtp_password ||
          data.from_email ||
          data.to_emails

        if (hasEmailChanges) {
          const toEmailsList = (data.to_emails || '')
            .split(',')
            .map((e) => e.trim())
            .filter((e) => e.length > 0)

          credentials = JSON.stringify({
            smtp_host: data.smtp_host,
            smtp_port: data.smtp_port,
            username: data.smtp_username,
            password: data.smtp_password,
            from_email: data.from_email,
            from_name: data.from_name,
            to_emails: toEmailsList.length > 0 ? toEmailsList : undefined,
            use_tls: data.use_tls,
            use_starttls: data.use_starttls,
            org_mail: data.org_mail,
          })
        }
      }

      // apiClient path: a STEP_UP_REQUIRED answer opens the re-authentication dialog and retries.
      await put(`/api/v1/integrations/${integration.id}/notification`, {
        name: data.name,
        description: data.description,
        credentials,
        channel_id: data.channel_id,
        channel_name: data.channel_name,
        // Severity filters (dynamic JSONB array)
        enabled_severities: data.enabled_severities,
        // Event type filters (dynamic JSONB array)
        enabled_event_types: data.enabled_event_types,
        // Advanced settings.
        // Send an explicit "" (not undefined) so clearing the template / picking
        // the Default preset actually resets it — the backend treats a nil
        // pointer as "no change", which previously made the old template stick.
        message_template: data.message_template ?? '',
        detail_level: data.detail_level,
        group_similar: data.group_similar,
        group_window_minutes: data.group_window_minutes,
        urgent_at_once: data.urgent_at_once,
      })

      toast.success(
        t('notifications.dialog.updated', 'Notification channel "{name}" updated', {
          name: data.name,
        })
      )
      handleClose()
      await onSuccess?.()
    } catch (error) {
      toast.error(getErrorMessage(error, 'Failed to update notification channel'))
    }
  }

  const Icon = providerConfig.icon

  return (
    <Dialog open={open} onOpenChange={handleClose}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <div
              className={cn(
                'flex h-8 w-8 items-center justify-center rounded-lg',
                providerConfig.bgColor
              )}
            >
              <Icon className={cn('h-4 w-4', providerConfig.color)} />
            </div>
            {t('notifications.dialog.editTitle', 'Edit {provider} channel', {
              provider:
                PROVIDER_LABELS[integration.provider] ||
                t('notifications.dialog.editProviderFallback', 'notification'),
            })}
          </DialogTitle>
          <DialogDescription>
            {t(
              'notifications.dialog.editDescription',
              'Update the configuration for this notification channel'
            )}
          </DialogDescription>
        </DialogHeader>

        <DialogForm onSubmit={handleSubmit(onSubmit)}>
          <DialogBody className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="name">{t('notifications.dialog.name', 'Name')}</Label>
              <Input
                id="name"
                placeholder={t('notifications.dialog.namePlaceholder', 'e.g., Security Alerts')}
                {...register('name')}
              />
              {errors.name && <p className="text-sm text-destructive">{errors.name.message}</p>}
            </div>

            {/* Non-email providers: single credential field */}
            {integration.provider !== 'email' && (
              <div className="space-y-2">
                <Label htmlFor="credentials">
                  {t('notifications.dialog.keepCurrent', '{label} (leave empty to keep current)', {
                    label: providerConfig.credentialLabel,
                  })}
                </Label>
                <SecretField
                  id="credentials"
                  placeholder={t(
                    'notifications.dialog.newValuePlaceholder',
                    'Enter new value to update...'
                  )}
                  {...register('credentials')}
                />
              </div>
            )}

            {/* Email provider: SMTP configuration fields */}
            {integration.provider === 'email' && (
              <div className="space-y-4 rounded-lg border p-4 bg-muted/30">
                <p className="text-sm font-medium">
                  {t(
                    'notifications.dialog.smtpConfigKeep',
                    'SMTP configuration (leave empty to keep current)'
                  )}
                </p>

                <div className="grid grid-cols-2 gap-3">
                  <div className="space-y-2">
                    <Label htmlFor="edit_smtp_host">
                      {t('notifications.dialog.smtpHost', 'SMTP host')}
                    </Label>
                    <Input
                      id="edit_smtp_host"
                      placeholder="smtp.gmail.com"
                      {...register('smtp_host')}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="edit_smtp_port">{t('notifications.dialog.port', 'Port')}</Label>
                    <Input
                      id="edit_smtp_port"
                      type="number"
                      placeholder="587"
                      {...register('smtp_port', { valueAsNumber: true })}
                    />
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div className="space-y-2">
                    <Label htmlFor="edit_smtp_username">
                      {t('notifications.dialog.username', 'Username')}
                    </Label>
                    <Input
                      id="edit_smtp_username"
                      placeholder="your@email.com"
                      {...register('smtp_username')}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="edit_smtp_password">
                      {t('notifications.dialog.password', 'Password')}
                    </Label>
                    <SecretField
                      id="edit_smtp_password"
                      placeholder={t('notifications.dialog.passwordPlaceholder', 'App password')}
                      {...register('smtp_password')}
                    />
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div className="space-y-2">
                    <Label htmlFor="edit_from_email">
                      {t('notifications.dialog.fromEmail', 'From email')}
                    </Label>
                    <Input
                      id="edit_from_email"
                      type="email"
                      placeholder="alerts@company.com"
                      {...register('from_email')}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="edit_from_name">
                      {t('notifications.dialog.fromName', 'From name')}
                    </Label>
                    <Input
                      id="edit_from_name"
                      placeholder={brand.name}
                      {...register('from_name')}
                    />
                  </div>
                </div>

                <div className="space-y-2">
                  <Label htmlFor="edit_to_emails">
                    {t('notifications.dialog.recipients', 'Recipients')}
                  </Label>
                  <Input
                    id="edit_to_emails"
                    placeholder="security@company.com, admin@company.com"
                    {...register('to_emails')}
                  />
                  <p className="text-xs text-muted-foreground">
                    {t(
                      'notifications.dialog.recipientsHelp',
                      'Comma-separated list of email addresses'
                    )}
                  </p>
                </div>

                <div className="flex items-center gap-6">
                  <div className="flex items-center space-x-2">
                    <Checkbox
                      id="edit_use_starttls"
                      checked={watch('use_starttls')}
                      onCheckedChange={(checked) => setValue('use_starttls', !!checked)}
                    />
                    <label htmlFor="edit_use_starttls" className="text-sm cursor-pointer">
                      {t('notifications.dialog.starttls', 'STARTTLS (port 587)')}
                    </label>
                  </div>
                  <div className="flex items-center space-x-2">
                    <Checkbox
                      id="edit_use_tls"
                      checked={watch('use_tls')}
                      onCheckedChange={(checked) => setValue('use_tls', !!checked)}
                    />
                    <label htmlFor="edit_use_tls" className="text-sm cursor-pointer">
                      {t('notifications.dialog.directTls', 'Direct TLS (port 465)')}
                    </label>
                  </div>
                </div>
                <div className="flex items-start space-x-2">
                  <Checkbox
                    id="edit_org_mail"
                    checked={watch('org_mail')}
                    onCheckedChange={(checked) => setValue('org_mail', !!checked)}
                  />
                  <div>
                    <label htmlFor="edit_org_mail" className="text-sm cursor-pointer">
                      {t('notificationChannels.emailOrgMail')}
                    </label>
                    <p className="text-xs text-muted-foreground">
                      {t('notificationChannels.emailOrgMailHelp')}
                    </p>
                  </div>
                </div>
              </div>
            )}

            {integration.provider === 'telegram' && (
              <div className="space-y-2">
                <Label htmlFor="channel_id">
                  {t('notifications.dialog.chatId', 'Chat ID')}{' '}
                  <span className="text-destructive">*</span>
                </Label>
                <Input
                  id="channel_id"
                  placeholder={t(
                    'notifications.dialog.chatIdPlaceholder',
                    'e.g., -1001274567890 or @channelname'
                  )}
                  {...register('channel_id', { required: integration.provider === 'telegram' })}
                />
                <p className="text-xs text-muted-foreground">
                  {t(
                    'notifications.dialog.chatIdHelpEdit',
                    'Get your chat ID: Add @userinfobot to your group or channel. For groups or channels, use the numeric ID (e.g., -1001274567890).'
                  )}
                </p>
              </div>
            )}

            {(integration.provider === 'slack' || integration.provider === 'teams') && (
              <div className="space-y-2">
                <Label htmlFor="channel_name">
                  {t('notifications.dialog.channelName', 'Channel name (optional)')}
                </Label>
                <Input
                  id="channel_name"
                  placeholder={t(
                    'notifications.dialog.channelNamePlaceholder',
                    'e.g., security-alerts'
                  )}
                  {...register('channel_name')}
                />
              </div>
            )}

            <div className="space-y-2">
              <Label htmlFor="description">
                {t('notifications.dialog.description', 'Description (optional)')}
              </Label>
              <Textarea
                id="description"
                placeholder={t(
                  'notifications.dialog.descriptionPlaceholder',
                  'Describe the purpose of this channel...'
                )}
                className="resize-none"
                {...register('description')}
              />
            </div>

            <div className="space-y-3">
              <Label>{t('notifications.dialog.severityFilters', 'Severity filters')}</Label>
              <p className="text-xs text-muted-foreground">
                {t(
                  'notifications.dialog.severityFiltersHelp',
                  'Select which severity levels should trigger notifications'
                )}
              </p>
              <div className="grid grid-cols-3 gap-3">
                {ALL_NOTIFICATION_SEVERITIES.map((severity) => {
                  const enabledSeverities = watch('enabled_severities')
                  const isChecked = enabledSeverities.includes(severity.value)
                  const colorClass =
                    SEVERITY_TEXT_COLORS[
                      (severity.value === 'none' ? 'info' : severity.value) as SeverityLevel
                    ]
                  return (
                    <div key={severity.value} className="flex items-center space-x-2">
                      <Checkbox
                        id={`edit_severity_${severity.value}`}
                        checked={isChecked}
                        onCheckedChange={(checked) => {
                          if (checked) {
                            setValue('enabled_severities', [...enabledSeverities, severity.value])
                          } else {
                            setValue(
                              'enabled_severities',
                              enabledSeverities.filter(
                                (s: NotificationSeverity) => s !== severity.value
                              )
                            )
                          }
                        }}
                      />
                      <label
                        htmlFor={`edit_severity_${severity.value}`}
                        className={cn('text-sm font-normal cursor-pointer', colorClass)}
                      >
                        {severity.label}
                      </label>
                    </div>
                  )
                })}
              </div>
              {errors.enabled_severities && (
                <p className="text-sm text-destructive">{errors.enabled_severities.message}</p>
              )}
            </div>

            <EventTypeSelector
              eventTypes={availableEventTypes}
              categories={eventCategories}
              value={watch('enabled_event_types')}
              onChange={(next) => setValue('enabled_event_types', next)}
              idPrefix="edit_event"
              isLoading={eventTypesLoading}
              error={eventTypesError}
            />

            {errors.enabled_event_types && (
              <p className="text-sm text-destructive">{errors.enabled_event_types.message}</p>
            )}

            {/* Advanced Settings */}
            <Collapsible open={advancedOpen} onOpenChange={setAdvancedOpen}>
              <CollapsibleTrigger asChild>
                <Button
                  type="button"
                  variant="ghost"
                  className="flex w-full items-center justify-between p-0 h-auto hover:bg-transparent"
                >
                  <div className="flex items-center gap-2 text-sm font-medium">
                    <Settings2 className="h-4 w-4" />
                    {t('notifications.dialog.advancedSettings', 'Advanced settings')}
                  </div>
                  <ChevronDown
                    className={cn('h-4 w-4 transition-transform', advancedOpen && 'rotate-180')}
                  />
                </Button>
              </CollapsibleTrigger>
              <CollapsibleContent className="space-y-4 pt-4">
                {/* Said only while the stored layout is unchanged: once edited,
                    the preview checks the new text. */}
                {(watch('message_template') || '') === (ext?.message_template || '') && (
                  <TemplateIssueNote issue={ext?.message_template_issue} className="text-sm" />
                )}
                <ChannelMessageSettings
                  idPrefix="edit"
                  detailLevel={watch('detail_level')}
                  onDetailLevelChange={(level) =>
                    setValue('detail_level', level, { shouldDirty: true })
                  }
                  template={watch('message_template') || ''}
                  onTemplateChange={(v) => setValue('message_template', v, { shouldDirty: true })}
                />

                <ChannelGroupingSettings
                  idPrefix="edit"
                  value={{
                    group_similar: watch('group_similar'),
                    group_window_minutes: watch('group_window_minutes'),
                    urgent_at_once: watch('urgent_at_once'),
                  }}
                  onChange={(next) => {
                    if (next.group_similar !== undefined)
                      setValue('group_similar', next.group_similar, { shouldDirty: true })
                    if (next.group_window_minutes !== undefined)
                      setValue('group_window_minutes', next.group_window_minutes, {
                        shouldDirty: true,
                      })
                    if (next.urgent_at_once !== undefined)
                      setValue('urgent_at_once', next.urgent_at_once, { shouldDirty: true })
                  }}
                />
              </CollapsibleContent>
            </Collapsible>
          </DialogBody>

          <DialogFooter>
            <Button type="button" variant="outline" onClick={handleClose}>
              {t('common.cancel', 'Cancel')}
            </Button>
            <Button type="submit" disabled={isSubmitting}>
              {isSubmitting && <Loader2 className="h-4 w-4 animate-spin" />}
              {t('notifications.dialog.save', 'Save changes')}
            </Button>
          </DialogFooter>
        </DialogForm>
      </DialogContent>
    </Dialog>
  )
}
