'use client'

import { useEffect, useState, type ReactNode } from 'react'
import { ArrowRight, ChevronDown, Lock, Sparkles } from 'lucide-react'

import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { EmptyState } from '@/features/shared/components/empty-state'
import {
  OrganizationChooser,
  type ChooserOrganization,
} from '@/features/tenant/components/organization-chooser'
import { useUrlFilter } from '@/hooks/use-url-param'
import { cn } from '@/lib/utils'

import type { McpStatus } from '../api/connections'
import { connectionName } from '../lib/connection-name'
import { describeInstallation } from '../lib/installation'
import { ClientSetup } from './client-setup'
import { InstallationAddress } from './installation-address'
import { JobWay } from './job-way'
import { useMachine } from './machine-choice'
import { McpKeyDialog } from './mcp-key-dialog'
import { NotOnAIList } from './not-on-ai-list'
import { OwnWay } from './own-way'
import { RegisterClientDialog } from './register-client-dialog'
import { Folded } from './setup-parts'
import { TroubleList, type TroubleId } from './trouble-list'
import { TrustCertificate } from './trust-certificate'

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
  /** What the organization's policy allows, on or off, and the address to use. */
  status?: Partial<McpStatus>
  /** The status is still being read: no command is shown with a guessed address. */
  statusLoading?: boolean
  /** Opens another tab; absent for a person who has only this one. */
  onOpenTab?: (tab: 'applications' | 'policy') => void
  /**
   * The person's organizations. With more than one, the page asks which one to
   * connect and gives its own address; the session stays where it is.
   */
  organizations?: ChooserOrganization[]
  /** The organization the session is in. */
  currentOrgId?: string
}

/**
 * How to connect. One question, where the AI runs, decides which steps show
 * (kept in the URL as `way`); beside or below them the list for when it does
 * not connect. Where the address does not let applications sign in, only the
 * steps with a key are left, and the page says why.
 */
export function ConnectPanel({
  orgName,
  canWriteKeys,
  canReadClients,
  canRegister,
  canJoin,
  status,
  statusLoading = false,
  onOpenTab,
  organizations = [],
  currentOrgId,
}: ConnectPanelProps) {
  const { t } = useTranslation()
  const [picked, setPicked] = useState<string | null>(null)
  const [urlWay, setWay] = useUrlFilter('way', 'app')
  const way = WAYS.includes(urlWay as Way) ? (urlWay as Way) : 'app'
  const mcpOff = status?.enabled === false
  const [keyOpen, setKeyOpen] = useState(false)
  const [registerOpen, setRegisterOpen] = useState(false)
  const [newKey, setNewKey] = useState<string | null>(null)
  const [guideOpen, setGuideOpen] = useState(false)
  const [troubleState, setTrouble] = useState<{ open: boolean; entry: TroubleId | null }>({
    open: false,
    entry: null,
  })
  const showTrouble = (entry: TroubleId) => {
    setTrouble({ open: true, entry })
    document.getElementById('mcp-trouble')?.scrollIntoView({ block: 'nearest' })
  }

  // From "the application still waits" straight to the sign-in for another machine.
  const [, setMachine] = useMachine()
  const [signInAgain, setSignInAgain] = useState(0)
  const toOtherMachine = () => {
    setMachine('other')
    setSignInAgain((n) => n + 1)
  }

  const [origin, setOrigin] = useState('')
  useEffect(() => {
    setOrigin(window.location.origin)
    // A link that names a way to sign in leads straight to that step.
    if (new URLSearchParams(window.location.search).has('signin')) setSignInAgain(1)
  }, [])
  const shared = describeInstallation(status, origin)
  const { signIn } = shared
  // A job without a person signs in with a key of this organization at the
  // shared address.
  const several = organizations.length > 1 && signIn && way !== 'job'
  const chosen = several ? organizations.find((o) => o.id === (picked ?? currentOrgId)) : undefined
  const installation = chosen
    ? { ...shared, endpoint: `${shared.endpoint}/o/${chosen.id}` }
    : shared
  const { endpoint } = installation
  const connection = chosen ? connectionName(chosen, organizations) : undefined
  // Registering and the settings belong to the organization of the session.
  const here = !chosen || chosen.id === currentOrgId
  const shownName = chosen?.name ?? orgName
  const ways: Record<Way, string> = {
    app: t('mcp.way.app', 'A ready-made AI application'),
    own: t('mcp.way.own', 'Your own AI agent'),
    job: t('mcp.way.job', 'A job without a person'),
  }

  // Whoever may read the settings learns what to change; a member, whom to ask.
  let offReason = t('mcp.signInOff.ask', 'Ask an administrator.')
  if (canReadClients) {
    offReason = installation.address.startsWith('http://')
      ? t(
          'mcp.signInOff.http',
          'The public address is {address}. AI applications sign in only over https. The platform administrator must put https in front of {product} and change the address.',
          { address: installation.address }
        )
      : t(
          'mcp.signInOff.address',
          'The platform administrator must set a public address with https and without a path.'
        )
  }

  const trouble = (
    <TroubleList
      endpoint={endpoint}
      ownCertificate={installation.privateCA.length > 0}
      open={troubleState.open}
      entry={troubleState.entry}
      onChange={(open, entry) => setTrouble({ open, entry })}
      onOpenTab={onOpenTab}
      onOtherMachine={way === 'job' ? undefined : toOtherMachine}
    />
  )
  let steps: ReactNode
  if (statusLoading || !origin) {
    steps = <Skeleton className="h-64 w-full" />
  } else if (!signIn && way !== 'job') {
    steps = (
      <EmptyState
        icon={Lock}
        title={t('mcp.signInOff.title', 'AI applications cannot sign in here')}
        description={offReason}
        data-testid="mcp-sign-in-off"
      />
    )
  } else if (way === 'app') {
    steps = (
      <ClientSetup
        signInAgain={signInAgain}
        installation={installation}
        toReconnect={here ? status?.to_reconnect : undefined}
        access={{
          orgName: shownName,
          canReadClients: here && canReadClients,
          canRegister: here && canRegister,
          onRegister: () => setRegisterOpen(true),
        }}
        mcpOff={here && mcpOff}
        connection={connection}
        organization={chosen?.name}
        codeAllowed={!here || status?.device_flow_allowed !== false}
        onTrouble={showTrouble}
        onOtherMachine={toOtherMachine}
      >
        {trouble}
      </ClientSetup>
    )
  } else {
    steps = (
      <>
        <Card>
          <CardContent className="space-y-6">
            {signIn && <InstallationAddress installation={installation} />}
            {installation.privateCA.length > 0 && (
              <Folded title={t('mcp.trust.title', "Trust this installation's certificate")}>
                <TrustCertificate fingerprints={installation.privateCA} />
              </Folded>
            )}
            {way === 'own' ? (
              <OwnWay
                key={signInAgain}
                startAtSignIn={signInAgain > 0}
                endpoint={endpoint}
                orgName={shownName}
                status={status}
                mcpOff={here && mcpOff}
                canReadClients={here && canReadClients}
                canRegister={here && canRegister}
                canJoin={here && canJoin}
                onRegister={() => setRegisterOpen(true)}
                onTrouble={showTrouble}
                onOtherMachine={toOtherMachine}
              />
            ) : (
              <JobWay
                endpoint={endpoint}
                orgName={orgName}
                canWriteKeys={canWriteKeys}
                keysOff={status?.api_keys_allowed === false}
                newKey={newKey}
                onGenerate={() => setKeyOpen(true)}
              />
            )}
          </CardContent>
        </Card>
        {trouble}
      </>
    )
  }

  return (
    <div className="space-y-5">
      <NotOnAIList />
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <Label htmlFor="mcp-way" className="text-muted-foreground font-normal">
          {t('mcp.way.title', 'What do you want to connect?')}
        </Label>
        <Select value={way} onValueChange={setWay}>
          <SelectTrigger id="mcp-way" className="max-md:w-full">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {WAYS.map((w) => (
              <SelectItem key={w} value={w}>
                {ways[w]}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>

      {several && (
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
            <span className="text-muted-foreground text-sm">
              {t('mcp.connect.organization', 'Organization')}
            </span>
            <div className="w-full min-w-0 md:w-72">
              <OrganizationChooser
                organizations={organizations}
                value={chosen?.id ?? ''}
                currentId={currentOrgId ?? null}
                onChange={setPicked}
                fallbackName={orgName}
              />
            </div>
          </div>
          <p className="text-muted-foreground text-sm">
            {t(
              'mcp.connect.ownConnection',
              'Each organization is its own connection. To add another, choose it and do the steps again.'
            )}
          </p>
        </div>
      )}

      {steps}

      <Button asChild variant="link" size="inline" className="text-start whitespace-normal">
        <Link href="/settings/me/connected-apps">
          {t('mcp.connect.yourConnections', 'See and disconnect your connected applications')}
          <ArrowRight className="ms-1 h-3.5 w-3.5 shrink-0" aria-hidden />
        </Link>
      </Button>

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
          // Registered for an application of the list: its steps show the id.
          onContinue={() => {
            if (way !== 'app') setWay('own')
          }}
        />
      )}
    </div>
  )
}
