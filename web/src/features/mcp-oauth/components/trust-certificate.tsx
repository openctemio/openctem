'use client'

import { Download } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { PLATFORM_CA_DOWNLOAD_PATH } from '@/features/sensors/components/platform-ca-panel'

import { CA_VARIABLES, type ApplicationId } from '../lib/client-setup'
import { CERTIFICATE_FILE, fingerprintGroups } from '../lib/installation'
import { Text } from './setup-parts'
import { SnippetBlock } from './snippet-block'

/**
 * How a computer comes to trust the installation's own certificate authority:
 * download, compare, tell the application. Never how to turn the check off.
 */
export function TrustCertificate({
  fingerprints,
  application,
  name,
}: {
  fingerprints: string[]
  application?: ApplicationId
  /** The application as people call it. */
  name?: string
}) {
  const { t } = useTranslation()
  const variable = application && CA_VARIABLES[application]
  return (
    <>
      <Text>
        {t(
          'mcp.trust.why',
          'This installation has its own certificate. Your computer needs to trust it once.'
        )}
      </Text>
      <Button asChild variant="outline" size="sm">
        <a href={PLATFORM_CA_DOWNLOAD_PATH} download={CERTIFICATE_FILE}>
          <Download aria-hidden />
          {t('mcp.trust.download', 'Download the certificate')}
        </a>
      </Button>
      {fingerprints.map((f) => (
        <SnippetBlock
          key={f}
          label={t('mcp.trust.sha', 'SHA-256 of the certificate')}
          code={fingerprintGroups(f)}
        />
      ))}
      <Text>
        {t(
          'mcp.trust.compare',
          'Compare it with the one your administrator gives you. Stop if they differ.'
        )}
      </Text>
      {variable ? (
        <>
          <SnippetBlock
            label={t('mcp.trust.command', 'Let {application} trust it', {
              application: name ?? '',
            })}
            code={`export ${variable}=~/Downloads/${CERTIFICATE_FILE}`}
          />
          <Text>
            {t(
              'mcp.trust.terminal',
              'It counts for this terminal window. Start the application from the same window.'
            )}
          </Text>
        </>
      ) : (
        <Text>
          {t(
            'mcp.trust.system',
            'Add the file to the certificates your operating system trusts, then restart the application. If it still refuses, its documentation names the setting.'
          )}
        </Text>
      )}
    </>
  )
}
