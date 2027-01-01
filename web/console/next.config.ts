/**
 * The platform administration console: its own Next.js app (RFC-022
 * revision 21), built from this directory (`npm run build:console`) into its
 * own image (openctem-console). It shares the web app's installed packages
 * and imports the shared code (UI components, i18n, API helpers) from
 * ../src through the `@/` alias; the tenant app never imports anything from
 * here. It serves only the console, at the root of its own site.
 */
import { existsSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import type { NextConfig } from 'next'

import { MOVED_CONSOLE_ADDRESSES } from './src/features/admin-console/config/moved-addresses'

/** web/: the root that holds node_modules and the shared source. */
const webRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')

const EXTENSION_ROOT = '../src/extensions'
const DEFAULT_ROOT = '../src/extension-default'
const EXTENSION_DIR = path.join(webRoot, 'src', 'extensions')

/**
 * Extension switch (server/docs/development/extensions.md, "Web"). The `@extension/*`
 * modules resolve to the empty default in src/extension-default, or with
 * EXTENSIONS=on to the extension mounted at src/extensions. Any other value
 * than unset or "on" is refused. A production build without the switch
 * refuses to run while an extension is mounted, so a default image can never
 * carry extension pages; an EXTENSIONS=on build without one fails to resolve.
 */
const EXTENSIONS = (process.env.EXTENSIONS || '').trim()
if (EXTENSIONS !== '' && EXTENSIONS !== 'on') {
  throw new Error(`EXTENSIONS must be unset or "on", got "${EXTENSIONS}"`)
}
if (EXTENSIONS !== 'on' && process.env.NODE_ENV === 'production' && existsSync(EXTENSION_DIR)) {
  throw new Error(`${EXTENSION_DIR} is mounted: build with EXTENSIONS=on, or remove it`)
}
const EXTENSION_ALIASES = {
  '@extension/*': EXTENSIONS === 'on' ? `${EXTENSION_ROOT}/*` : `${DEFAULT_ROOT}/*`,
}

const nextConfig: NextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  devIndicators: false,
  output: 'standalone',
  // The application is read-only at run time: what the server makes again stays
  // in memory (../next.config.ts).
  experimental: { isrFlushToDisk: false },
  // Trace and bundle from web/, so the shared source and packages resolve.
  outputFileTracingRoot: webRoot,
  turbopack: { root: webRoot, resolveAlias: EXTENSION_ALIASES },

  async redirects() {
    return Object.entries(MOVED_CONSOLE_ADDRESSES).map(([source, destination]) => ({
      source,
      destination,
      permanent: true,
    }))
  },

  /**
   * Response headers of every console response. The per-request nonce CSP is
   * set by src/proxy.ts. Together they keep a page of another origin (the
   * tenant site included) from framing the console, holding a window handle
   * on it, embedding its resources or reading its responses.
   */
  async headers() {
    return [
      {
        source: '/:path*',
        headers: [
          // HTTPS only from the first visit on: in host mode (its own host
          // name) nothing else sets it. Browsers ignore it over plain HTTP.
          { key: 'Strict-Transport-Security', value: 'max-age=31536000' },
          { key: 'X-Frame-Options', value: 'DENY' },
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'Referrer-Policy', value: 'no-referrer' },
          { key: 'Cross-Origin-Opener-Policy', value: 'same-origin' },
          { key: 'Cross-Origin-Resource-Policy', value: 'same-origin' },
          { key: 'Origin-Agent-Cluster', value: '?1' },
          {
            key: 'Permissions-Policy',
            value: 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
          },
        ],
      },
      {
        // Pages and API responses are never cached; hashed static assets are.
        source: '/((?!_next/static/).*)',
        headers: [{ key: 'Cache-Control', value: 'no-store' }],
      },
    ]
  },

  allowedDevOrigins: (process.env.NEXT_ALLOWED_DEV_ORIGINS ?? '')
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean),
}

export default nextConfig
