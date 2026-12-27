import { DEV_VERSION, getAppVersion } from '@/lib/app-version'
import { loadDictionary, translate } from '@/lib/i18n'
import { pageFilesGuardScript } from '@/lib/page-files-guard'

/**
 * The first script of every page, written into the page itself: it repairs a
 * load whose files got lost, or says so
 * (server/docs/specs/lost-page-files.md). Its texts come from the server's
 * dictionary, because the browser's may be the file that is missing.
 */
export async function PageFilesGuard({ locale, nonce }: { locale: string; nonce?: string }) {
  const { version, commit } = getAppVersion()
  const dictionary = await loadDictionary(locale)
  const script = pageFilesGuardScript({
    build: [version ?? DEV_VERSION, commit].filter(Boolean).join('+'),
    message: translate(dictionary, 'errors.pageFilesLost', 'This page did not load completely.'),
    button: translate(dictionary, 'errors.routeError.reload', 'Reload'),
  })
  // The browser hides the nonce from the page, so it differs when React compares.
  return (
    <script
      nonce={nonce}
      suppressHydrationWarning
      dangerouslySetInnerHTML={{ __html: script }} // security-review: allow WEB-RAW-HTML our own code and fixed texts, see pageFilesGuardScript
    />
  )
}
