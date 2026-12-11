'use client'

import { useState, useEffect } from 'react'
import { codeText } from '@/lib/api/error-message'
import { csrfFetch } from '@/lib/api/client'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { Loader2, Link2, CheckCircle, XCircle, Eye, EyeOff } from 'lucide-react'
import { toast } from 'sonner'
import { azureOrganizationMissing } from '../lib/azure-organization'
import { useTranslation } from '@/context/i18n-provider'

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
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { cn } from '@/lib/utils'

import { ProviderIcon } from './provider-icon'
import {
  createSCMConnectionSchema,
  type CreateSCMConnectionFormData,
  SCM_PROVIDER_OPTIONS,
  DEFAULT_BASE_URLS,
} from '../schemas/scm-connection.schema'
import { useCreateIntegrationApi, invalidateSCMIntegrationsCache } from '@/features/integrations'

interface AddConnectionDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  onSuccess?: () => void
}

type TestStatus = 'idle' | 'testing' | 'success' | 'error'

interface TestResult {
  repositoryCount: number
  organization?: string
  username?: string
}

export function AddConnectionDialog({ open, onOpenChange, onSuccess }: AddConnectionDialogProps) {
  const { t } = useTranslation()
  const [testStatus, setTestStatus] = useState<TestStatus>('idle')
  const [testError, setTestError] = useState<string>('')
  const [testResult, setTestResult] = useState<TestResult | null>(null)
  const [showToken, setShowToken] = useState(false)

  const form = useForm<CreateSCMConnectionFormData>({
    resolver: zodResolver(createSCMConnectionSchema),
    defaultValues: {
      name: '',
      provider: 'github',
      authType: 'token',
      baseUrl: DEFAULT_BASE_URLS.github,
      accessToken: '',
      scmOrganization: '',
    },
  })

  const { trigger: createConnection, isMutating } = useCreateIntegrationApi()

  const selectedProvider = form.watch('provider')

  // Reset state when dialog opens
  useEffect(() => {
    if (open) {
      setTestStatus('idle')
      setTestError('')
      setTestResult(null)
      setShowToken(false)
    }
  }, [open])

  // Update base URL when provider changes
  const handleProviderChange = (provider: string) => {
    form.setValue('provider', provider as CreateSCMConnectionFormData['provider'])
    form.setValue('baseUrl', DEFAULT_BASE_URLS[provider] || '')
    // Reset test status when provider changes
    setTestStatus('idle')
    setTestError('')
    setTestResult(null)
  }

  // Test connection without creating
  const handleTestConnection = async () => {
    const values = form.getValues()

    // Validate required fields for test
    const isValid = await form.trigger(['accessToken'])
    if (!isValid) {
      return
    }
    if (azureOrganizationMissing(values.provider, values.scmOrganization)) {
      form.setError('scmOrganization', {
        message: t(
          'scmConnections.field.organizationRequired',
          'Enter the Azure DevOps organization: the name in dev.azure.com/<organization>.'
        ),
      })
      form.setFocus('scmOrganization')
      return
    }

    setTestStatus('testing')
    setTestError('')
    setTestResult(null)

    try {
      const response = await csrfFetch('/api/v1/integrations/test-credentials', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          category: 'scm',
          provider: values.provider,
          base_url: values.baseUrl || DEFAULT_BASE_URLS[values.provider],
          auth_type: values.authType,
          credentials: values.accessToken,
          scm_organization: values.scmOrganization || undefined,
        }),
      })

      const data = await response.json()

      if (!response.ok) {
        throw new Error(data.message || t('scmConnections.add.testFailed', 'Test failed'))
      }

      if (data.success) {
        setTestStatus('success')
        setTestResult({
          repositoryCount: data.repository_count || 0,
          organization: data.organization,
          username: data.username,
        })
      } else {
        setTestStatus('error')
        setTestError(
          codeText(
            data.code,
            data.message,
            t('scmConnections.add.connectionTestFailed', 'Connection test failed')
          )
        )
      }
    } catch (error) {
      setTestStatus('error')
      setTestError(
        error instanceof Error
          ? error.message
          : t('scmConnections.add.testError', 'Failed to test connection')
      )
    }
  }

  // Create connection (without testing first)
  const onSubmit = async (data: CreateSCMConnectionFormData) => {
    if (azureOrganizationMissing(data.provider, data.scmOrganization)) {
      form.setError('scmOrganization', {
        message: t(
          'scmConnections.field.organizationRequired',
          'Enter the Azure DevOps organization: the name in dev.azure.com/<organization>.'
        ),
      })
      form.setFocus('scmOrganization')
      return
    }
    try {
      await createConnection({
        name: data.name,
        category: 'scm',
        provider: data.provider,
        auth_type: data.authType,
        base_url: data.baseUrl || DEFAULT_BASE_URLS[data.provider],
        credentials: data.accessToken,
        scm_organization: data.scmOrganization,
      })

      toast.success(
        t('scmConnections.add.created', 'Connection "{name}" created.', {
          name: data.name,
        })
      )
      await invalidateSCMIntegrationsCache()
      form.reset()
      setTestStatus('idle')
      setTestError('')
      setTestResult(null)
      onOpenChange(false)
      onSuccess?.()
    } catch (error) {
      toast.error(
        error instanceof Error
          ? error.message
          : t('scmConnections.add.createFailed', 'Failed to create connection')
      )
    }
  }

  const handleClose = () => {
    form.reset()
    setTestStatus('idle')
    setTestError('')
    setTestResult(null)
    onOpenChange(false)
  }

  return (
    <Dialog open={open} onOpenChange={handleClose}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Link2 className="h-5 w-5" />
            {t('scmConnections.add.title', 'Add source control connection')}
          </DialogTitle>
          <DialogDescription>
            {t(
              'scmConnections.add.description',
              'Connect your source code management platform to import repositories'
            )}
          </DialogDescription>
        </DialogHeader>

        <Form {...form}>
          <DialogForm onSubmit={form.handleSubmit(onSubmit)}>
            {/* Provider Selection */}
            <DialogBody className="space-y-4">
              <FormField
                control={form.control}
                name="provider"
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>{t('scmConnections.field.provider', 'Provider')}</FormLabel>
                    <Select onValueChange={handleProviderChange} defaultValue={field.value}>
                      <FormControl>
                        <SelectTrigger>
                          <SelectValue
                            placeholder={t(
                              'scmConnections.field.providerPlaceholder',
                              'Select a provider'
                            )}
                          />
                        </SelectTrigger>
                      </FormControl>
                      <SelectContent>
                        {SCM_PROVIDER_OPTIONS.map((option) => (
                          <SelectItem key={option.value} value={option.value}>
                            <div className="flex items-center gap-2">
                              <ProviderIcon provider={option.value} className="h-4 w-4" />
                              <span>{option.label}</span>
                            </div>
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <FormDescription>
                      {SCM_PROVIDER_OPTIONS.find((o) => o.value === selectedProvider)?.description}
                    </FormDescription>
                    <FormMessage />
                  </FormItem>
                )}
              />

              {/* Connection Name */}
              <FormField
                control={form.control}
                name="name"
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>{t('scmConnections.field.name', 'Connection name')}</FormLabel>
                    <FormControl>
                      <Input
                        placeholder={t(
                          'scmConnections.field.namePlaceholder',
                          'e.g., My GitHub Enterprise'
                        )}
                        {...field}
                      />
                    </FormControl>
                    <FormDescription>
                      {t(
                        'scmConnections.field.nameHelp',
                        'A friendly name to identify this connection'
                      )}
                    </FormDescription>
                    <FormMessage />
                  </FormItem>
                )}
              />

              {/* Base URL (optional for cloud services) */}
              <FormField
                control={form.control}
                name="baseUrl"
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>{t('scmConnections.field.baseUrl', 'Base URL')}</FormLabel>
                    <FormControl>
                      <Input placeholder={DEFAULT_BASE_URLS[selectedProvider]} {...field} />
                    </FormControl>
                    <FormDescription>
                      {t(
                        'scmConnections.field.baseUrlHelp',
                        'Leave default for cloud services, or enter your self-hosted URL'
                      )}
                    </FormDescription>
                    <FormMessage />
                  </FormItem>
                )}
              />

              {/* Organization: optional, except for Azure DevOps, which lists nothing without it */}
              <FormField
                control={form.control}
                name="scmOrganization"
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>
                      {selectedProvider === 'azure_devops'
                        ? t('scmConnections.field.organizationAzure', 'Organization')
                        : t(
                            'scmConnections.field.organization',
                            'Organization or group (optional)'
                          )}
                    </FormLabel>
                    <FormControl>
                      <Input
                        placeholder={t(
                          'scmConnections.field.organizationPlaceholder',
                          'e.g., my-org'
                        )}
                        {...field}
                      />
                    </FormControl>
                    <FormDescription>
                      {selectedProvider === 'azure_devops'
                        ? t(
                            'scmConnections.field.organizationAzureHelp',
                            'Required. Azure DevOps lists repositories inside one organization: the name in dev.azure.com/<organization>.'
                          )
                        : t(
                            'scmConnections.field.organizationHelp',
                            'Limit repositories to a specific organization or group'
                          )}
                    </FormDescription>
                    <FormMessage />
                  </FormItem>
                )}
              />

              {/* Access Token */}
              <FormField
                control={form.control}
                name="accessToken"
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>
                      {t('scmConnections.field.token', 'Personal access token')}
                    </FormLabel>
                    <FormControl>
                      <div className="relative">
                        <Input
                          type={showToken ? 'text' : 'password'}
                          placeholder={t(
                            'scmConnections.add.tokenPlaceholder',
                            'Enter your access token'
                          )}
                          className="pe-10"
                          {...field}
                          onChange={(e) => {
                            field.onChange(e)
                            // Reset test status when token changes
                            if (testStatus !== 'idle') {
                              setTestStatus('idle')
                              setTestError('')
                              setTestResult(null)
                            }
                          }}
                        />
                        <IconButton
                          label={
                            showToken
                              ? t('common.secret.hide', 'Hide value')
                              : t('common.secret.show', 'Show value')
                          }
                          type="button"
                          variant="ghost"
                          size="icon-sm"
                          className="absolute right-0 top-1/2 -translate-y-1/2 px-3 py-2 hover:bg-transparent"
                          onClick={() => setShowToken(!showToken)}
                        >
                          {showToken ? (
                            <EyeOff className="h-4 w-4 text-muted-foreground" />
                          ) : (
                            <Eye className="h-4 w-4 text-muted-foreground" />
                          )}
                        </IconButton>
                      </div>
                    </FormControl>
                    <FormDescription>
                      {t(
                        'scmConnections.add.tokenHelp',
                        'Token requires read access to repositories'
                      )}
                    </FormDescription>
                    <FormMessage />
                  </FormItem>
                )}
              />

              {/* Test Connection Status */}
              {testStatus !== 'idle' && (
                <div
                  className={cn(
                    'rounded-lg border p-3',
                    testStatus === 'success' && 'border-success/50 bg-success/10',
                    testStatus === 'error' && 'border-destructive/50 bg-destructive/10',
                    testStatus === 'testing' && 'border-info/50 bg-info/10'
                  )}
                >
                  <div className="flex items-center gap-2">
                    {testStatus === 'testing' && (
                      <>
                        <Loader2 className="h-4 w-4 animate-spin text-info" />
                        <span className="text-sm text-info">
                          {t('scmConnections.add.testing', 'Testing connection...')}
                        </span>
                      </>
                    )}
                    {testStatus === 'success' && (
                      <div className="flex flex-col gap-1">
                        <div className="flex items-center gap-2">
                          <CheckCircle className="h-4 w-4 text-success" />
                          <span className="text-sm text-success">
                            {t('scmConnections.add.testOk', 'Connection successful')}
                          </span>
                        </div>
                        {testResult && (
                          <div className="text-xs text-muted-foreground ms-6">
                            {testResult.username && (
                              <span>
                                {t('scmConnections.add.testUser', 'User: {name}', {
                                  name: testResult.username,
                                })}
                              </span>
                            )}
                            {testResult.organization && (
                              <span>
                                {' | '}
                                {t('scmConnections.add.testOrganization', 'Organization: {name}', {
                                  name: testResult.organization,
                                })}
                              </span>
                            )}
                            <span>
                              {' | '}
                              {t(
                                'scmConnections.add.testRepositories',
                                '{count, plural, one {# repository} other {# repositories}} found',
                                { count: testResult.repositoryCount }
                              )}
                            </span>
                          </div>
                        )}
                      </div>
                    )}
                    {testStatus === 'error' && (
                      <>
                        <XCircle className="h-4 w-4 text-destructive" />
                        <span className="text-sm text-destructive">
                          {testError || t('scmConnections.add.testFail', 'Connection failed')}
                        </span>
                      </>
                    )}
                  </div>
                </div>
              )}
            </DialogBody>

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={handleTestConnection}
                disabled={testStatus === 'testing' || isMutating}
              >
                {testStatus === 'testing' ? (
                  <Loader2 className="me-2 h-4 w-4 animate-spin" />
                ) : null}
                {t('scmIntegration.actions.test', 'Test connection')}
              </Button>
              <Button type="submit" disabled={isMutating || testStatus === 'testing'}>
                {isMutating ? <Loader2 className="me-2 h-4 w-4 animate-spin" /> : null}
                {t('scmIntegration.page.addConnection', 'Add connection')}
              </Button>
            </DialogFooter>
          </DialogForm>
        </Form>
      </DialogContent>
    </Dialog>
  )
}
