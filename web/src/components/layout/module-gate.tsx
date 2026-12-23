'use client'

import { type ReactNode } from 'react'
import Link from '@/components/link'
import { Main } from '@/components/layout'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { ShieldOff, ArrowLeft } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { useTenantModules } from '@/features/integrations/api/use-tenant-modules'

interface ModuleGateProps {
  /** Parent module ID (e.g., 'assets', 'findings') */
  moduleId: string
  /** Sub-module slug to check (e.g., 'cloud-resources', 'domains') */
  subModuleSlug?: string
  /** Back link URL (defaults to parent page) */
  backUrl?: string
  /** Back link label */
  backLabel?: string
  children: ReactNode
}

/**
 * Gates page access based on module/sub-module visibility.
 * Shows "module not enabled" page when the module is disabled for the tenant.
 */
export function ModuleGate({
  moduleId,
  subModuleSlug,
  backUrl = '/assets',
  backLabel,
  children,
}: ModuleGateProps) {
  const { t } = useTranslation()
  const back = backLabel ?? t('common.back', 'Back')
  const { moduleIds, subModules, isLoading } = useTenantModules()

  if (isLoading) {
    return (
      <Main>
        <div className="space-y-4 py-8">
          <Skeleton className="h-8 w-48" />
          <Skeleton className="h-4 w-72" />
        </div>
      </Main>
    )
  }

  // If the API reports no module list, allow access
  if (moduleIds.length === 0) {
    return <>{children}</>
  }

  // Check parent module
  if (!moduleIds.includes(moduleId)) {
    return (
      <ModuleDisabledPage
        message={t(
          'nav.moduleGate.moduleOff',
          'The {module} module is not enabled for your organization.',
          {
            module: moduleId,
          }
        )}
        backUrl={backUrl}
        backLabel={back}
      />
    )
  }

  // Check sub-module if specified
  if (subModuleSlug) {
    const parentSubModules = subModules[moduleId] || []

    // If parent has sub-modules configured, check visibility
    if (parentSubModules.length > 0) {
      const subModule = parentSubModules.find((m) => m.slug === subModuleSlug)
      // Block if sub-module not found (filtered out by API because disabled) OR explicitly disabled
      if (!subModule || !subModule.is_active || subModule.release_status === 'disabled') {
        return (
          <ModuleDisabledPage
            message={t(
              'nav.moduleGate.featureOff',
              'This feature is not enabled for your organization.'
            )}
            backUrl={backUrl}
            backLabel={back}
          />
        )
      }
    }
  }

  return <>{children}</>
}

function ModuleDisabledPage({
  message,
  backUrl,
  backLabel,
}: {
  message: string
  backUrl: string
  backLabel: string
}) {
  const { t } = useTranslation()
  return (
    <Main>
      <div className="flex flex-col items-center justify-center py-20">
        <div className="rounded-full bg-muted p-4">
          <ShieldOff className="h-8 w-8 text-muted-foreground" />
        </div>
        <h2 className="mt-4 text-section font-semibold">
          {t('nav.moduleGate.title', 'Module not available')}
        </h2>
        <p className="mt-2 max-w-md text-center text-sm text-muted-foreground">{message}</p>
        <p className="mt-1 text-xs text-muted-foreground">
          {t('nav.moduleGate.hint', 'Ask your administrator to turn this module on.')}
        </p>
        <Link href={backUrl} className="mt-6">
          <Button variant="outline">
            <ArrowLeft className="h-4 w-4" />
            {backLabel}
          </Button>
        </Link>
      </div>
    </Main>
  )
}
