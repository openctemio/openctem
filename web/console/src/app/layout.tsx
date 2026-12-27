import type { Metadata, Viewport } from 'next'
import { headers } from 'next/headers'
import { preload } from 'react-dom'

import './console.css'
import { Providers } from '@/app/providers'
import { getDirFromLocale, defaultLocale, isSupportedLocale } from '@/lib/i18n'
import { NavProgressBar } from '@/components/layout/nav-progress'
import { PageFilesGuard } from '@/components/layout/page-files-guard'
import { brandSettings } from '@/lib/brand-settings'
import { BRAND_INK } from '@/lib/brand'
import { firstPaintFonts } from '@console/lib/first-paint-fonts'

/** The page title comes from the instance brand, like the tenant app's. */
export async function generateMetadata(): Promise<Metadata> {
  const brand = await brandSettings()
  return { title: brand.name, robots: { index: false, follow: false } }
}

/** Browser chrome takes the brand ink (the mobile address bar, an installed app's title bar). */
export const viewport: Viewport = { themeColor: BRAND_INK }

/**
 * Root layout of the platform console app: the shared providers (theme,
 * i18n, brand, SWR) and nothing of the tenant shell.
 */
export default async function ConsoleRootLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  const h = await headers()
  const requested = h.get('x-locale')
  const locale = isSupportedLocale(requested) ? requested : defaultLocale
  const dir = getDirFromLocale(locale)
  for (const href of firstPaintFonts(locale)) {
    preload(href, { as: 'font', type: 'font/woff2', crossOrigin: 'anonymous' })
  }
  // Per-request CSP nonce from src/proxy.ts, for the theme's inline script.
  const nonce = h.get('x-nonce') ?? undefined
  const brand = await brandSettings()
  const brandStyle = brand.primaryColor
    ? ({ '--primary': brand.primaryColor } as React.CSSProperties)
    : undefined
  return (
    <html lang={locale} dir={dir} style={brandStyle} suppressHydrationWarning>
      <body className="antialiased" suppressHydrationWarning>
        <PageFilesGuard locale={locale} nonce={nonce} />
        <Providers dir={dir} locale={locale} nonce={nonce} brand={brand}>
          {children}
        </Providers>
        <NavProgressBar />
      </body>
    </html>
  )
}
