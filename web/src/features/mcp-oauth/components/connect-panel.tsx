'use client'

import { useEffect, useState } from 'react'
import { ArrowRight, ChevronDown, Sparkles } from 'lucide-react'

import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { OptionCards } from '@/components/ui/option-cards'
import { useTranslation } from '@/context/i18n-provider'
import { useUrlFilter } from '@/hooks/use-url-param'
import { cn } from '@/lib/utils'

import type { McpStatus } from '../api/connections'
import { ClientSetup } from './client-setup'
import { JobWay } from './job-way'
import { McpKeyDialog } from './mcp-key-dialog'
import { NotOnAIList } from './not-on-ai-list'
import { OwnWay } from './own-way'
import { RegisterClientDialog } from './register-client-dialog'
import { TroubleList, type TroubleId } from './trouble-list'

type Way = 'app' | 'own' | 'job'
const WAYS: Way[] = ['app', 'own', 'job']

interface ConnectPanelProps {
  orgName: string
  canWriteKeys: boolean
  /** Reads, and registers, applications of the organization. */
  canReadClients: boolean
  canRegister: boolean
  /** May change teams; others are told whom to ask. */
  canJoin: boolean
  /** What the organization's policy allows, on or off. */
  status?: Partial<McpStatus>
  /** Opens another tab; absent for a person who has only this one. */
  onOpenTab?: (tab: 'applications' | 'policy') => void
}

/**
 * How to connect. It asks one question first, where the AI runs, and shows
 * only the steps of that answer (kept in the URL as `way`), then the list for
 * when it does not connect.
 */
export function ConnectPanel({
  orgName,
  canWriteKeys,
  canReadClients,
  canRegister,
  canJoin,
  status,
  onOpenTab,
}: ConnectPanelProps) {
  const { t } = useTranslation()
  const [urlWay, setWay] = useUrlFilter('way', '')
  const way = WAYS.includes(urlWay as Way) ? (urlWay as Way) : ''
  const mcpOff = status?.enabled === false
  const [keyOpen, setKeyOpen] = useState(false)
  const [registerOpen, setRegisterOpen] = useState(false)
  const [newKey, setNewKey] = useState<string | null>(null)
  const [guideOpen, setGuideOpen] = useState(false)
  const [trouble, setTrouble] = useState<{ open: boolean; entry: TroubleId | null }>({
    open: false,
    entry: null,
  })
  const showTrouble = (entry: TroubleId) => {
    setTrouble({ open: true, entry })
    document.getElementById('mcp-trouble')?.scrollIntoView({ block: 'nearest' })
  }

  // The MCP endpoint is served under the API path on this origin (the Next
  // proxy forwards /api/v1/* to the backend).
  const [origin, setOrigin] = useState('')
  useEffect(() => {
    setOrigin(window.location.origin)
  }, [])
  const endpoint = `${origin}/api/v1/mcp`

  return (
    <div className="space-y-5">
      <NotOnAIList />
      <Card>
        <CardContent className="space-y-6">
          <div className="space-y-3">
            <h2 id="mcp-way" className="text-sm font-semibold">
              {t('mcp.way.title', 'Where does your AI run?')}
            </h2>
            <OptionCards
              labelledBy="mcp-way"
              value={way}
              onChange={setWay}
              className="lg:grid-cols-3"
              options={[
                {
                  key: 'app',
                  label: t('mcp.way.app', 'In a ready-made AI application'),
                  hint: t(
                    'mcp.way.appHint',
                    'Claude, Codex, Cursor, VS Code and other applications'
                  ),
                },
                {
                  key: 'own',
                  label: t('mcp.way.own', 'In your own AI agent'),
                  hint: t('mcp.way.ownHint', 'On a computer or in your own network'),
                },
                {
                  key: 'job',
                  label: t('mcp.way.job', 'In a job without a person'),
                  hint: t('mcp.way.jobHint', 'CI or a scheduled script'),
                },
              ]}
            />
          </div>
          {way && (
            <div className="border-t pt-6">
              {way === 'app' && (
                <ClientSetup
                  endpoint={endpoint}
                  deviceUrl={`${origin}/oauth/device`}
                  mcpOff={mcpOff}
                  onTrouble={showTrouble}
                />
              )}
              {way === 'own' && (
                <OwnWay
                  endpoint={endpoint}
                  orgName={orgName}
                  status={status}
                  mcpOff={mcpOff}
                  canReadClients={canReadClients}
                  canRegister={canRegister}
                  canJoin={canJoin}
                  onRegister={() => setRegisterOpen(true)}
                  onTrouble={showTrouble}
                />
              )}
              {way === 'job' && (
                <JobWay
                  endpoint={endpoint}
                  orgName={orgName}
                  canWriteKeys={canWriteKeys}
                  keysOff={status?.api_keys_allowed === false}
                  newKey={newKey}
                  onGenerate={() => setKeyOpen(true)}
                />
              )}
            </div>
          )}
          <Button asChild variant="link" size="inline" className="text-start whitespace-normal">
            <Link href="/settings/me/connected-apps">
              {t('mcp.connect.yourConnections', 'See and disconnect your connected applications')}
              <ArrowRight className="ms-1 h-3.5 w-3.5 shrink-0" aria-hidden />
            </Link>
          </Button>
        </CardContent>
      </Card>

      <TroubleList
        endpoint={endpoint}
        open={trouble.open}
        entry={trouble.entry}
        onChange={(open, entry) => setTrouble({ open, entry })}
        onOpenTab={onOpenTab}
      />

      <Collapsible open={guideOpen} onOpenChange={setGuideOpen}>
        <Card className="gap-0 py-0">
          <CollapsibleTrigger className="flex w-full items-center justify-between gap-3 px-6 py-4 text-start">
            <span className="text-sm font-medium">
              {t('mcp.guide.title', 'Write pentest reports with AI')}
            </span>
            <ChevronDown
              className={cn('h-4 w-4 transition-transform', guideOpen && 'rotate-180')}
              aria-hidden
            />
          </CollapsibleTrigger>
          <CollapsibleContent>
            <CardContent className="space-y-4 pb-6 text-sm">
              <ol className="list-decimal space-y-2 ps-5">
                <li>
                  {t(
                    'mcp.guide.step1',
                    'Pull context with the read tools get_campaign, list_campaign_findings, list_retests, list_finding_templates and campaign_report_stats.'
                  )}
                </li>
                <li>
                  {t(
                    'mcp.guide.step2',
                    'Draft each section with the prompts exec_summary, finding_writeup, remediation_guidance and attack_narrative.'
                  )}
                </li>
                <li>
                  {t(
                    'mcp.guide.step3',
                    'Review the draft and paste it into the finding or campaign editor. The application writes nothing.'
                  )}
                </li>
              </ol>
              <div className="border-primary/40 bg-primary/5 flex items-start gap-2 rounded-md border p-3">
                <Sparkles className="text-primary mt-0.5 h-4 w-4 shrink-0" aria-hidden />
                <p className="text-muted-foreground">
                  {t(
                    'mcp.guide.evidenceNote',
                    'Evidence files and attachments are never sent to the AI: the tools return only counts.'
                  )}
                </p>
              </div>
            </CardContent>
          </CollapsibleContent>
        </Card>
      </Collapsible>

      {canWriteKeys && (
        <McpKeyDialog
          open={keyOpen}
          onOpenChange={setKeyOpen}
          mcpOff={mcpOff}
          canJoin={canJoin}
          onCreated={setNewKey}
          onSignIn={() => {
            setKeyOpen(false)
            setWay('own')
          }}
        />
      )}
      {canRegister && (
        <RegisterClientDialog
          open={registerOpen}
          onOpenChange={setRegisterOpen}
          onContinue={() => setWay('own')}
        />
      )}
    </div>
  )
}
