'use client'

import { useState } from 'react'
import { toast } from 'sonner'
import { mutate } from '@/lib/swr-mutate'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogBody,
} from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Plus, Trash2 } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { RuleSuggestions } from '@/features/shared/components/rule-suggestions'
import { EmptyState } from '@/features/shared/components/empty-state'
import { useUpdateIntegrationApi } from '../api/use-integrations-api'
import type { Integration } from '../types/integration.types'

// ── editing model ──────────────────────────────────────────
// Match dimensions are edited as comma-separated text (simple + matches the
// backend, which accepts a string or array and lower-cases everything).
interface RuleDraft {
  projectKey: string
  issueType: string
  severity: string
  scope: string
  criticality: string
  tag: string
  assetGroup: string
  /** The stored rule this draft was read from; absent for a new one. */
  stored?: StoredRule
}

/** The API accepts one value as text or several as a list. */
type StoredValues = string | string[]
type StoredMatch = Record<string, StoredValues>
type StoredRule = { match?: StoredMatch; project_key?: string; issue_type?: string }

/** Every condition of a rule, with the draft field that edits it. */
const CONDITIONS = [
  ['severity', 'severity'],
  ['scope', 'scope'],
  ['criticality', 'criticality'],
  ['tag', 'tag'],
  ['asset_group', 'assetGroup'],
] as const

function csvToArray(s: string): string[] {
  return s
    .split(',')
    .map((v) => v.trim().toLowerCase())
    .filter(Boolean)
}

function arrayToCsv(a?: StoredValues): string {
  return typeof a === 'string' ? a : (a ?? []).join(', ')
}

/**
 * The rule to store for a draft. A condition the person did not change keeps
 * its stored value, and one this dialog does not know is carried over: a rule
 * that loses a condition matches more findings and sends their tickets to its
 * project.
 */
function ruleFromDraft(draft: RuleDraft): StoredRule {
  const match: StoredMatch = { ...draft.stored?.match }
  for (const [condition, field] of CONDITIONS) {
    if (draft[field] === arrayToCsv(match[condition])) continue
    const values = csvToArray(draft[field])
    if (values.length) match[condition] = values
    else delete match[condition]
  }
  const rule: StoredRule = { ...draft.stored, project_key: draft.projectKey.trim() }
  if (Object.keys(match).length) rule.match = match
  else delete rule.match
  if (draft.issueType.trim()) rule.issue_type = draft.issueType.trim()
  else delete rule.issue_type
  return rule
}

function getTicketingConfig(integration: Integration): Record<string, unknown> {
  const cfg = integration.config as Record<string, unknown> | undefined
  return (cfg?.ticketing as Record<string, unknown> | undefined) ?? {}
}

function draftsFromConfig(integration: Integration): RuleDraft[] {
  const routing = (getTicketingConfig(integration).routing as StoredRule[] | undefined) ?? []
  return routing.map((r) => ({
    projectKey: r.project_key ?? '',
    issueType: r.issue_type ?? '',
    severity: arrayToCsv(r.match?.severity),
    scope: arrayToCsv(r.match?.scope),
    criticality: arrayToCsv(r.match?.criticality),
    tag: arrayToCsv(r.match?.tag),
    assetGroup: arrayToCsv(r.match?.asset_group),
    stored: r,
  }))
}

function emptyDraft(): RuleDraft {
  return {
    projectKey: '',
    issueType: '',
    severity: '',
    scope: '',
    criticality: '',
    tag: '',
    assetGroup: '',
  }
}

/** A suggested routing condition (the person picks the project). */
interface RoutingSuggestion {
  severity?: string[]
  scope?: string[]
  criticality?: string[]
}

/**
 * Edit config.ticketing.routing — ordered rules that route a finding's ticket to
 * a project by matching the finding/asset attributes (RFC-006 Phase 4a,
 * api#209). First match wins; rules without a project key are dropped on save.
 */
export function RoutingRulesDialog({
  integration,
  open,
  onOpenChange,
}: {
  integration: Integration
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const { t } = useTranslation()
  const [rules, setRules] = useState<RuleDraft[]>(() => draftsFromConfig(integration))
  const { trigger: update, isMutating } = useUpdateIntegrationApi(integration.id)

  function updateRule(index: number, patch: Partial<RuleDraft>) {
    setRules((prev) => prev.map((r, i) => (i === index ? { ...r, ...patch } : r)))
  }

  function addRule() {
    setRules((prev) => [...prev, emptyDraft()])
  }

  /** A suggestion becomes a new rule at the end; the person adds the project. */
  function addSuggested(sg: RoutingSuggestion) {
    setRules((prev) => [
      ...prev,
      {
        ...emptyDraft(),
        severity: arrayToCsv(sg.severity),
        scope: arrayToCsv(sg.scope),
        criticality: arrayToCsv(sg.criticality),
      },
    ])
  }

  function removeRule(index: number) {
    setRules((prev) => prev.filter((_, i) => i !== index))
  }

  async function handleSave() {
    // Drop rules with no destination project (they could never route).
    const routing = rules.filter((r) => r.projectKey.trim() !== '').map(ruleFromDraft)

    try {
      const existingConfig = (integration.config as Record<string, unknown>) ?? {}
      const existingTicketing = (existingConfig.ticketing as Record<string, unknown>) ?? {}
      await update({
        config: {
          ...existingConfig,
          ticketing: { ...existingTicketing, routing },
        },
      })
      toast.success(t('ticketingIntegration.routing.saved', 'Routing rules saved'))
      await mutate(
        (key) => typeof key === 'string' && key.startsWith('/api/v1/integrations'),
        undefined,
        { revalidate: true }
      )
      onOpenChange(false)
    } catch {
      toast.error(t('ticketingIntegration.routing.saveFailed', 'Failed to save routing rules'))
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="lg">
        <DialogHeader>
          <DialogTitle>
            {t('ticketingIntegration.routing.title', 'Routing rules for {name}', {
              name: integration.name,
            })}
          </DialogTitle>
          <DialogDescription>
            {t(
              'ticketingIntegration.routing.description',
              "Route a finding's ticket to a project by matching its attributes. Rules are checked from the top; the first match wins, then the default project. Conditions are comma-separated and case-insensitive; leave a condition blank to match anything."
            )}
          </DialogDescription>
        </DialogHeader>

        <DialogBody>
          <div className="space-y-4">
            {/* Use adds the suggested conditions as a new rule; the person
                picks the project and saves. */}
            <RuleSuggestions<RoutingSuggestion>
              kind="ticket-routing"
              enabled={open}
              query={{ integration_id: integration.id }}
              onUse={(sg) => addSuggested(sg.rule)}
            />
            {rules.length === 0 && (
              <EmptyState
                card={false}
                title={t('ticketingIntegration.routing.emptyTitle', 'No routing rules')}
                description={t(
                  'ticketingIntegration.routing.empty',
                  'Tickets use the default project. Add a rule to route by severity or asset.'
                )}
              />
            )}

            {rules.map((rule, i) => (
              <div key={i} className="space-y-3 rounded-lg border p-3">
                <div className="flex items-center justify-between">
                  <span className="text-muted-foreground text-xs font-medium">
                    {t('ticketingIntegration.routing.rule', 'Rule {n}', { n: i + 1 })}
                  </span>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    onClick={() => removeRule(i)}
                    aria-label={t('ticketingIntegration.routing.remove', 'Remove rule {n}', {
                      n: i + 1,
                    })}
                  >
                    <Trash2 className="h-4 w-4" />
                  </Button>
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div className="space-y-1">
                    <Label htmlFor={`pk-${i}`}>
                      {t('ticketingIntegration.routing.projectKey', 'Project key')}
                    </Label>
                    <Input
                      id={`pk-${i}`}
                      value={rule.projectKey}
                      onChange={(e) => updateRule(i, { projectKey: e.target.value.toUpperCase() })}
                      placeholder={t(
                        'ticketingIntegration.routing.projectKeyPlaceholder',
                        'e.g. PAY'
                      )}
                    />
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor={`it-${i}`}>
                      {t('ticketingIntegration.routing.issueType', 'Issue type (optional)')}
                    </Label>
                    <Input
                      id={`it-${i}`}
                      value={rule.issueType}
                      onChange={(e) => updateRule(i, { issueType: e.target.value })}
                      placeholder={t(
                        'ticketingIntegration.routing.issueTypePlaceholder',
                        'e.g. Bug'
                      )}
                    />
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div className="space-y-1">
                    <Label htmlFor={`sev-${i}`}>
                      {t('ticketingIntegration.routing.severity', 'Severity')}
                    </Label>
                    <Input
                      id={`sev-${i}`}
                      value={rule.severity}
                      onChange={(e) => updateRule(i, { severity: e.target.value })}
                      placeholder={t(
                        'ticketingIntegration.routing.severityPlaceholder',
                        'critical, high'
                      )}
                    />
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor={`scope-${i}`}>
                      {t('ticketingIntegration.routing.scope', 'Asset scope')}
                    </Label>
                    <Input
                      id={`scope-${i}`}
                      value={rule.scope}
                      onChange={(e) => updateRule(i, { scope: e.target.value })}
                      placeholder={t(
                        'ticketingIntegration.routing.scopePlaceholder',
                        'external, cloud'
                      )}
                    />
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor={`crit-${i}`}>
                      {t('ticketingIntegration.routing.criticality', 'Asset criticality')}
                    </Label>
                    <Input
                      id={`crit-${i}`}
                      value={rule.criticality}
                      onChange={(e) => updateRule(i, { criticality: e.target.value })}
                      placeholder={t(
                        'ticketingIntegration.routing.criticalityPlaceholder',
                        'critical, high'
                      )}
                    />
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor={`tag-${i}`}>
                      {t('ticketingIntegration.routing.tags', 'Finding tags')}
                    </Label>
                    <Input
                      id={`tag-${i}`}
                      value={rule.tag}
                      onChange={(e) => updateRule(i, { tag: e.target.value })}
                      placeholder={t(
                        'ticketingIntegration.routing.tagsPlaceholder',
                        'pci, payments'
                      )}
                    />
                  </div>
                  <div className="col-span-2 space-y-1">
                    <Label htmlFor={`group-${i}`}>
                      {t('ticketingIntegration.routing.assetGroups', 'Asset groups')}
                    </Label>
                    <Input
                      id={`group-${i}`}
                      value={rule.assetGroup}
                      onChange={(e) => updateRule(i, { assetGroup: e.target.value })}
                      placeholder={t(
                        'ticketingIntegration.routing.assetGroupsPlaceholder',
                        'payments, web shop'
                      )}
                    />
                  </div>
                </div>
              </div>
            ))}

            <Button type="button" variant="outline" size="sm" onClick={addRule}>
              <Plus className="h-4 w-4" />
              {t('ticketingIntegration.routing.add', 'Add rule')}
            </Button>
          </div>
        </DialogBody>

        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            {t('ticketingIntegration.common.cancel', 'Cancel')}
          </Button>
          <Button type="button" onClick={handleSave} disabled={isMutating}>
            {isMutating
              ? t('ticketingIntegration.common.saving', 'Saving...')
              : t('ticketingIntegration.routing.save', 'Save rules')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
