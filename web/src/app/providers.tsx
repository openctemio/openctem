'use client'

import { useEffect } from 'react'
import { useParams, usePathname } from 'next/navigation'
import { ThemeProvider } from '@/context/theme-provider'
import { DirectionProvider } from '@/context/direction-provider'
import { I18nProvider } from '@/context/i18n-provider'
import { BrandProvider } from '@/context/brand-provider'
import type { Brand } from '@/lib/brand'
import { SWRProvider } from '@/lib/swr-config'
import { AppToaster } from '@/components/app-toaster'
import { config as zodConfig } from 'zod/v4/core'
import {
  installClientErrorListeners,
  routePatternOf,
  setClientErrorRoute,
} from '@/lib/client-errors'
import { installDeploymentSkewGuard } from '@/lib/deployment-skew'
import { installInputModality } from '@/lib/input-modality'
import { pageStarted } from '@/lib/page-files-guard'
import { watchUnsavedInput } from '@/lib/unsaved-input'

// The CSP has no 'unsafe-eval' (src/lib/middleware/csp.ts). Zod probes for
// `new Function` on its first parse to pick its JIT path; the probe is caught,
// but the browser still reports a script-src violation for it. Jitless skips
// the probe (and the JIT, which the policy would block anyway).
//
// `config` from zod's core, not `z.config` from 'zod': the global config is
// shared (globalThis.__zod_globalConfig), and importing `z` here put all of
// zod (~90 KB gzipped) into every page's first-load JS. Pages with forms load
// it in their own chunks.
zodConfig({ jitless: true })

export function Providers({
  children,
  dir,
  locale,
  nonce,
  brand,
}: {
  children: React.ReactNode
  dir: 'ltr' | 'rtl'
  locale: string
  /** CSP nonce for the theme script (see src/proxy.ts). */
  nonce?: string
  /** The instance brand, read on the server (src/lib/brand-settings.ts). */
  brand: Brand
}) {
  // Count uncaught errors and chunk-load failures for operator alerting
  // (fixed values only; see src/lib/client-errors.ts). The report names the
  // page by its route template (/findings/[id]), never its address.
  useEffect(() => installClientErrorListeners(), [])
  const pathname = usePathname()
  const params = useParams()
  useEffect(() => {
    setClientErrorRoute(routePatternOf(pathname ?? '/', params))
  }, [pathname, params])

  // The page runs: the guard of its files stops waiting (src/lib/page-files-guard.ts).
  useEffect(() => pageStarted(), [])

  // A tab left open during an upgrade calls server actions that no longer exist:
  // reload once, or ask when something was typed (src/lib/deployment-skew.ts).
  useEffect(() => watchUnsavedInput(), [])
  useEffect(() => installDeploymentSkewGuard(), [])

  // Focus rings follow the keyboard only: `data-input` on <html> gates the
  // `focus-visible:` variant (src/lib/input-modality.ts, globals.css).
  useEffect(() => installInputModality(), [])

  // Initialize Web Vitals reporting (lazy load to avoid bundling optional dependencies)
  useEffect(() => {
    // Only load web-vitals module if Sentry DSN is configured
    if (process.env.NEXT_PUBLIC_SENTRY_DSN) {
      import('@/lib/web-vitals')
        .then((module) => module.initWebVitals())
        .catch(() => {
          // Module not available, skip silently
        })
    }
  }, [])

  return (
    <ThemeProvider
      attribute="class"
      defaultTheme="system"
      enableSystem
      disableTransitionOnChange
      nonce={nonce}
    >
      <SWRProvider>
        <DirectionProvider dir={dir}>
          <BrandProvider brand={brand}>
            <I18nProvider locale={locale}>{children}</I18nProvider>
          </BrandProvider>
          <AppToaster />
        </DirectionProvider>
      </SWRProvider>
    </ThemeProvider>
  )
}
