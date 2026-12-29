'use client'

import { AlertTriangle, KeyRound } from 'lucide-react'

import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { GuidedStep, GuidedSteps, useOpenStep } from '@/features/shared/components/guided-step'

import { NextButton, Text } from './setup-parts'
import { SnippetBlock, ValueRows, type ValueRow } from './snippet-block'

/** The variable every command reads the key from; the key itself is in none. */
export const KEY_VARIABLE = 'OPENCTEM_KEY'

interface JobWayProps {
  endpoint: string
  orgName: string
  canWriteKeys: boolean
  /** The organization refuses API keys on the MCP server. */
  keysOff: boolean
  /** The key just made: shown once, never stored. */
  newKey: string | null
  onGenerate: () => void
}

/** Connect a job with nobody at the keyboard: a key, kept in its secret store. */
export function JobWay({
  endpoint,
  orgName,
  canWriteKeys,
  keysOff,
  newKey,
  onGenerate,
}: JobWayProps) {
  const { t } = useTranslation()
  const { stepProps, go } = useOpenStep([!!newKey, false, false, false])
  const command = t('mcp.steps.command', 'Command')

  if (keysOff) {
    return (
      <p role="note" className="flex items-start gap-2 rounded-md border p-3 text-sm">
        <AlertTriangle className="text-warning mt-0.5 h-4 w-4 shrink-0" aria-hidden />
        {t(
          'mcp.job.keysOff',
          'Your organization does not allow API keys here. An owner or administrator can turn them on under Policy.'
        )}
      </p>
    )
  }

  const secret: ValueRow[] = [
    { label: t('mcp.job.variable', 'Variable name'), value: KEY_VARIABLE },
  ]
  if (newKey) secret.push({ label: t('mcp.key.key', 'Key'), value: newKey })

  return (
    <div className="space-y-4" data-testid="mcp-job-way">
      <GuidedSteps className="space-y-4">
        <GuidedStep
          as="li"
          n={1}
          id="mcp-job-1"
          title={t('mcp.job.key', 'Make a key')}
          state={newKey ? 'done' : 'todo'}
          {...stepProps(1)}
        >
          {canWriteKeys ? (
            <>
              <Text>
                {t(
                  'mcp.job.keyWhy',
                  'The key only reads and belongs to your account. The key of a service account works only while the person responsible for the account, who created it, may use AI.'
                )}
              </Text>
              <div className="flex flex-wrap gap-2">
                <Button type="button" size="sm" onClick={onGenerate}>
                  <KeyRound aria-hidden />
                  {t('mcp.key.generate', 'Generate key')}
                </Button>
                <Button asChild size="sm" variant="outline">
                  <Link href="/settings/service-accounts">
                    {t('mcp.job.serviceAccounts', 'Service accounts')}
                  </Link>
                </Button>
              </div>
            </>
          ) : (
            <Text>
              {t(
                'mcp.job.askAdmin',
                'You may not make API keys. Ask an owner or administrator of {org} for that right, or for the key of a service account. That key works only while the person who created the account may use AI.',
                { org: orgName }
              )}
            </Text>
          )}
        </GuidedStep>

        <GuidedStep
          as="li"
          n={2}
          id="mcp-job-2"
          title={t('mcp.job.secret', 'Keep the key in the secret store of the job')}
          {...stepProps(2)}
        >
          {newKey && (
            <p role="status" className="flex items-start gap-2 text-sm font-medium">
              <AlertTriangle className="text-warning mt-0.5 h-4 w-4 shrink-0" aria-hidden />
              {t('mcp.job.once', 'Copy the key now: it is shown only once.')}
            </p>
          )}
          <ValueRows rows={secret} />
          <Text>{t('mcp.job.never', 'Never write the key into source code or a prompt.')}</Text>
          <NextButton onClick={() => go(3)} />
        </GuidedStep>

        <GuidedStep
          as="li"
          n={3}
          id="mcp-job-3"
          title={t('mcp.job.try', 'Try the key')}
          {...stepProps(3)}
        >
          <Text>{t('mcp.job.tryHow', 'This answers with the tools the key can use.')}</Text>
          <SnippetBlock
            label={command}
            code={[
              `curl -sS ${endpoint} \\`,
              `  -H "Authorization: Bearer $${KEY_VARIABLE}" \\`,
              '  -H "Content-Type: application/json" \\',
              `  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'`,
            ].join('\n')}
          />
          <NextButton onClick={() => go(4)} />
        </GuidedStep>

        <GuidedStep
          as="li"
          n={4}
          id="mcp-job-4"
          title={t('mcp.job.settings', 'Fill in the settings of the AI')}
          {...stepProps(4)}
        >
          <ValueRows
            rows={[
              { label: t('mcp.connect.address', 'Address'), value: endpoint },
              {
                label: t('mcp.job.header', 'Header'),
                value: `Authorization: Bearer $${KEY_VARIABLE}`,
              },
            ]}
          />
          <SnippetBlock
            label={t('mcp.connect.clientConfig', 'Client configuration')}
            code={JSON.stringify(
              {
                mcpServers: {
                  openctem: {
                    type: 'http',
                    url: endpoint,
                    headers: { Authorization: `Bearer \${${KEY_VARIABLE}}` },
                  },
                },
              },
              null,
              2
            )}
          />
        </GuidedStep>
      </GuidedSteps>
      <p className="text-muted-foreground text-xs">
        {t('mcp.job.notTried', 'Not tried with a particular AI application yet.')}
      </p>
    </div>
  )
}
