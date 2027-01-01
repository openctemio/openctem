'use client'

import { useEffect, useMemo, useRef } from 'react'
import { useRouter } from 'next/navigation'
import { BookOpen } from 'lucide-react'
import Link from '@/components/link'

import { Main } from '@/components/layout'
import { Button } from '@/components/ui/button'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { useTranslation } from '@/context/i18n-provider'
import { AIActivityCard } from '@/features/ai-triage/components/ai-activity-card'
import { AIAgentsSection } from '@/features/ai-triage/components/ai-agents-section'
import { AIAutonomyCard } from '@/features/ai-triage/components/ai-autonomy-card'
import { AIAutoTriageCard } from '@/features/ai-triage/components/ai-auto-triage-card'
import { AIButtonNotice } from '@/features/ai-triage/components/ai-button-notice'
import { AIConsentCard } from '@/features/ai-triage/components/ai-consent-card'
import { AIPauseButton, AIPausedNotice } from '@/features/ai-triage/components/ai-pause'
import { AIMaskingSection } from '@/features/ai-triage/components/ai-masking-section'
import { AISourceCard } from '@/features/ai-triage/components/ai-source-card'
import { AIStatusStrip, type AISettingsTab } from '@/features/ai-triage/components/ai-status-strip'
import { AIUsageCard } from '@/features/ai-triage/components/ai-usage-card'
import { AIUseCasesSection } from '@/features/ai-triage/components/ai-use-cases-section'
import { useAIConfig } from '@/features/ai-triage/api/use-ai-triage-api'
import { useAIMasking } from '@/features/ai-triage/api/use-ai-masking'
import { useAISettings } from '@/features/ai-triage/api/use-ai-settings'
import { AssistantSettingsCard } from '@/features/assistant/components/assistant-settings-card'
import { useTenantModules } from '@/features/integrations/api/use-tenant-modules'
import {
  ErrorState,
  PageHeader,
  ReadOnlyNotice,
  PageStack,
  SettingsSaveScope,
} from '@/features/shared'
import { useUrlFilter } from '@/hooks/use-url-param'
import { Permission, useCanMutate, useHasPermission } from '@/lib/permissions'

/**
 * Settings anchors (settings-nav.ts) link to `#<id>`: open the tab that holds
 * the element so search results still land on it.
 */
const ANCHOR_TAB: Record<string, AISettingsTab> = {
  'ai-triage': 'provider',
  'ai-source': 'provider',
  'ai-use-cases': 'use-cases',
  'ai-autonomy': 'use-cases',
  'ai-assistant': 'assistant',
  'ai-auto-triage': 'features',
  'ai-agents': 'features',
  'ai-usage': 'limits',
  'ai-masking': 'limits',
  'ai-activity': 'activity',
}

const KNOWLEDGE_URL = '/settings/ai/knowledge'

/**
 * Settings > AI: a status strip, then the tabs (the tab is in the URL).
 * Provider: the organization's consent and where the AI comes from
 * (api docs: architecture/ai-triage.md). Use cases: per kind of AI result,
 * whether it waits for a person or applies on its own and how much data is
 * sent (architecture/ai-use-cases.md). Assistant: whether members may ask it,
 * what is sent and the limits (architecture/ai-assistant-settings.md).
 * Features: automatic triage and the AI agents (architecture/ai-analysis.md).
 * Limits and data: use against the limit and the masking of what is sent
 * (architecture/ai-context-masking.md). Activity: the latest AI events from the
 * audit log. Knowledge has its own page. Each part is its own section component;
 * tabs that read data mount when first opened and stay, so typed text is kept;
 * one save bar serves every tab. Whoever may lower limits but not read the settings
 * sees the tabs that hold the limits. Until an owner or administrator turns it on, no
 * finding content is sent to an AI provider.
 */
export default function AISettingsPage() {
  const { t } = useTranslation()
  const canEdit = useCanMutate('PUT /api/v1/organization/settings/ai')
  // Whoever may only lower limits: the API refuses what would raise one.
  const canLimit = useCanMutate('PUT /api/v1/organization/settings/ai/autonomy')
  const canRead = useHasPermission(Permission.AISettingsRead)
  const canReadKnowledge = useHasPermission(Permission.AIKnowledgeRead)
  const { moduleIds } = useTenantModules()
  // The audit log is a module: without it there is no activity to show.
  const canReadAudit = useHasPermission(Permission.AuditRead) && moduleIds.includes('audit')
  const settings = useAISettings(canRead)
  // Usage is live data: read it on mount, not from the bootstrap's copy.
  const config = useAIConfig({ revalidateIfStale: true, dedupingInterval: 2000 })
  const masking = useAIMasking(canRead)
  const [urlTab, setUrlTab] = useUrlFilter('tab', 'provider')

  const available = useMemo<AISettingsTab[]>(
    () => [
      ...(canRead ? (['provider'] as const) : []),
      'use-cases',
      'assistant',
      'features',
      ...(canRead ? (['limits'] as const) : []),
      ...(canReadAudit ? (['activity'] as const) : []),
    ],
    [canRead, canReadAudit]
  )
  const tab: AISettingsTab = available.includes(urlTab as AISettingsTab)
    ? (urlTab as AISettingsTab)
    : available[0]

  // The hash names where a settings search result points. Follow it once on
  // arrival: the ref stops the effect from pulling the user back to the anchor
  // tab after they switch tabs. A tab that is not available yet (permissions
  // still loading) leaves the ref unset, so the effect retries when it is.
  const hashHandled = useRef(false)
  // Knowledge was a tab here: its links lead to its own page.
  const router = useRouter()
  useEffect(() => {
    if (urlTab === 'knowledge' || window.location.hash === '#ai-knowledge')
      router.replace(KNOWLEDGE_URL)
  }, [router, urlTab])
  useEffect(() => {
    if (hashHandled.current) return
    const target = ANCHOR_TAB[window.location.hash.slice(1)]
    if (!target) {
      hashHandled.current = true
      return
    }
    if (!available.includes(target)) return
    hashHandled.current = true
    if (target !== tab) setUrlTab(target)
  }, [available, tab, setUrlTab])

  // A refresh that fails keeps the numbers already read.
  // Usage is the exception: what is at hand is a copy from the sign-in, not today's use.
  const unread = [settings, masking].filter((read) => read.error && !read.data)
  const failed = config.error ? [...unread, config] : unread
  // On the first tab the card of the failed setting says it itself.
  const saidByCard = tab === 'provider' && failed.includes(settings)
  // Settings that were not read do not say that the AI is off.
  const enabled = !settings.data || settings.data.enabled

  return (
    <Main>
      <PageStack width="form">
        <PageHeader
          title={t('settings.ai.title', 'AI settings')}
          description={t(
            'settings.ai.description',
            'Choose the provider, the data it receives and the limits.'
          )}
        >
          <AIPauseButton />
          {canReadKnowledge && (
            <Button asChild variant="outline">
              <Link href={KNOWLEDGE_URL}>
                <BookOpen aria-hidden />
                {t('settings.ai.knowledge.title', 'Knowledge')}
              </Link>
            </Button>
          )}
        </PageHeader>

        <AIPausedNotice />
        {!canEdit && (
          <ReadOnlyNotice
            reason={
              canLimit
                ? t(
                    'settings.ai.limitOnly',
                    'You can turn things off and lower limits here. The rest is for owners and administrators.'
                  )
                : t(
                    'settings.ai.readOnly',
                    'Only owners and administrators can change this setting.'
                  )
            }
          />
        )}

        {canRead && (
          <AIStatusStrip
            settings={settings.data}
            config={config.error ? undefined : config.data}
            configFailed={!!config.error}
            masking={masking.data}
            loading={settings.isLoading || config.isLoading || masking.isLoading}
            error={unread[0]?.error}
            onTab={setUrlTab}
          />
        )}
        {failed.length > 0 && !saidByCard && (
          <ErrorState
            title={t('settings.ai.title', 'AI settings')}
            error={failed[0].error}
            onRetry={() => failed.forEach((read) => void read.mutate())}
          />
        )}

        <SettingsSaveScope>
          <Tabs value={tab} onValueChange={setUrlTab}>
            <TabsList>
              {canRead && (
                <TabsTrigger value="provider">
                  {t('settings.ai.tabs.provider', 'Provider')}
                </TabsTrigger>
              )}
              <TabsTrigger value="use-cases">
                {t('settings.ai.tabs.useCases', 'Use cases')}
              </TabsTrigger>
              <TabsTrigger value="assistant">
                {t('settings.ai.tabs.assistant', 'Assistant')}
              </TabsTrigger>
              <TabsTrigger value="features">
                {t('settings.ai.tabs.features', 'Features')}
              </TabsTrigger>
              {canRead && (
                <TabsTrigger value="limits">
                  {t('settings.ai.tabs.limits', 'Limits and data')}
                </TabsTrigger>
              )}
              {available.includes('activity') && (
                <TabsTrigger value="activity">
                  {t('settings.ai.tabs.activity', 'Activity')}
                </TabsTrigger>
              )}
            </TabsList>

            <TabsContent keep value="provider">
              <PageStack>
                <AIButtonNotice settings={settings.data} config={config.data} canEdit={canEdit} />
                <AIConsentCard
                  settings={settings.data}
                  isLoading={settings.isLoading}
                  error={settings.error}
                  onRetry={() => void settings.mutate()}
                  canEdit={canEdit}
                  onSaved={async (next) => {
                    await settings.mutate(next, { revalidate: false })
                    await config.mutate()
                  }}
                />
                {settings.data && (
                  <AISourceCard
                    settings={settings.data}
                    canEdit={canEdit}
                    onSaved={async (next) => {
                      await settings.mutate(next, { revalidate: false })
                      await config.mutate()
                    }}
                  />
                )}
              </PageStack>
            </TabsContent>

            <TabsContent keep value="use-cases">
              <PageStack>
                <AIUseCasesSection canEdit={canLimit} aiEnabled={enabled} />
                <AIAutonomyCard canEdit={canLimit} />
              </PageStack>
            </TabsContent>

            <TabsContent keep value="assistant">
              <AssistantSettingsCard
                canEdit={canLimit}
                ownProvider={settings.data?.source === 'own'}
              />
            </TabsContent>

            <TabsContent keep value="features">
              <PageStack>
                <AIAutoTriageCard canEdit={canLimit} aiEnabled={enabled} />
                <AIAgentsSection />
              </PageStack>
            </TabsContent>

            <TabsContent keep value="limits">
              <PageStack>
                <AIUsageCard
                  config={config.data}
                  isLoading={config.isLoading}
                  error={config.error}
                  onRetry={() => void config.mutate()}
                  canEdit={canEdit}
                />
                <AIMaskingSection canEdit={canEdit} canStop={canLimit} />
              </PageStack>
            </TabsContent>

            {available.includes('activity') && (
              <TabsContent value="activity">
                <AIActivityCard />
              </TabsContent>
            )}
          </Tabs>
        </SettingsSaveScope>
      </PageStack>
    </Main>
  )
}
