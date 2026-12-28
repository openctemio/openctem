'use client'

import { useEffect, useState } from 'react'
import { ChevronDown } from 'lucide-react'
import { toast } from 'sonner'

import Link from '@/components/link'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { OptionCards } from '@/components/ui/option-cards'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { useTranslation } from '@/context/i18n-provider'
import { PAGE_TITLE_ID } from '@/features/shared/components/page-header'
import { SettingsSaveBar } from '@/features/shared/components/settings-save-bar'
import { getErrorMessage } from '@/lib/api/error-handler'
import { cn } from '@/lib/utils'

import { type ActGroup, type ActMode, type ActWay, type AIActs, updateAIActs } from '../api/ai-acts'

type Sets = Record<string, ActWay>

const setsOf = (a: AIActs): Sets =>
  Object.fromEntries(a.groups.flatMap((g) => (g.set ? [[g.group, g.set]] : [])))

/** The name of a kind of work and one line on what it covers. */
function useGroupText() {
  const { t } = useTranslation()
  return (group: string): { name: string; hint?: string } => {
    switch (group) {
      case 'read_findings':
        return {
          name: t('mcp.acts.group.readFindings', 'Findings and how to fix them'),
          hint: t('mcp.acts.group.readFindings.hint', 'Vulnerabilities, tasks, requests'),
        }
      case 'read_assets':
        return {
          name: t('mcp.acts.group.readAssets', 'Assets and scope'),
          hint: t('mcp.acts.group.readAssets.hint', 'Machines, applications, attack paths'),
        }
      case 'read_scans':
        return { name: t('mcp.acts.group.readScans', 'Scans') }
      case 'read_compliance':
        return { name: t('mcp.acts.group.readCompliance', 'Compliance') }
      case 'read_pentest':
        return {
          name: t('mcp.acts.group.readPentest', 'Pentest'),
          hint: t('mcp.acts.group.readPentest.hint', 'Only campaigns the person is a member of'),
        }
      case 'comment':
        return {
          name: t('mcp.acts.group.comment', 'Comment'),
          hint: t('mcp.acts.group.comment.hint', 'What a pentest client reads asks first'),
        }
      case 'take_work':
        return { name: t('mcp.acts.group.takeWork', 'Take work you give it') }
      case 'fix':
        return {
          name: t('mcp.acts.group.fix', 'Report fixes'),
          hint: t('mcp.acts.group.fix.hint', 'Can start checks and update tickets'),
        }
      case 'request':
        return {
          name: t('mcp.acts.group.request', 'File and withdraw requests'),
          hint: t('mcp.acts.group.request.hint', 'Somebody else decides them'),
        }
      case 'pentest_draft':
        return {
          name: t('mcp.acts.group.pentestDraft', 'Pentest drafts'),
          hint: t('mcp.acts.group.pentestDraft.hint', 'Another member confirms each one'),
        }
      case 'assign':
        return {
          name: t('mcp.acts.group.assign', 'Assign findings'),
          hint: t('mcp.acts.group.assign.hint', 'To a person or a group'),
        }
      case 'status':
        return {
          name: t('mcp.acts.group.status', 'Change status and severity'),
          hint: t('mcp.acts.group.status.hint', 'Can start checks and update tickets'),
        }
      case 'tasks':
        return {
          name: t('mcp.acts.group.tasks', 'Remediation tasks'),
          hint: t('mcp.acts.group.tasks.hint', 'Create, change and close'),
        }
      case 'pentest_result':
        return {
          name: t('mcp.acts.group.pentestResult', 'Pentest results'),
          hint: t('mcp.acts.group.pentestResult.hint', 'Findings, retests and campaigns'),
        }
      case 'assets':
        return {
          name: t('mcp.acts.group.assets', 'Change assets'),
          hint: t('mcp.acts.group.assets.hint', 'Add, edit and import'),
        }
      case 'scans':
        return {
          name: t('mcp.acts.group.scans', 'Start scans'),
          hint: t('mcp.acts.group.scans.hint', 'Sends traffic to your systems'),
        }
      case 'bulk':
        return { name: t('mcp.acts.group.bulk', 'Change many at once') }
      case 'export':
        return {
          name: t('mcp.acts.group.export', 'Send data out'),
          hint: t('mcp.acts.group.export.hint', 'Reports, exports and tickets'),
        }
      case 'delete':
        return { name: t('mcp.acts.group.delete', 'Delete') }
      default:
        return { name: group.replaceAll('_', ' ') }
    }
  }
}

/**
 * One choice for the organization; the kinds of work stay closed until
 * somebody opens them, and then show only what a tool can do today.
 */
export function AIActsForm({
  acts,
  canEdit,
  triageConfirms = false,
}: {
  acts: AIActs
  canEdit: boolean
  /** The platform's AI triage confirms findings by itself in this organization. */
  triageConfirms?: boolean
}) {
  const { t } = useTranslation()
  const groupText = useGroupText()
  const [mode, setMode] = useState<ActMode>(acts.mode)
  const [sets, setSets] = useState<Sets>(() => setsOf(acts))
  const [open, setOpen] = useState(false)
  const [saving, setSaving] = useState(false)

  const reset = (a: AIActs) => {
    setMode(a.mode)
    setSets(setsOf(a))
  }
  useEffect(() => reset(acts), [acts])

  const before = setsOf(acts)
  const changes = [
    ...(mode !== acts.mode ? [t('mcp.acts.title', 'When AI has to ask')] : []),
    ...acts.groups
      .filter((g) => sets[g.group] !== before[g.group])
      .map((g) => groupText(g.group).name),
  ]
  const different = Object.keys(sets).length

  const choose = (g: ActGroup, way: ActWay) =>
    setSets((s) => {
      const next = { ...s }
      if (way === g.by_mode[mode]) delete next[g.group]
      else next[g.group] = way
      return next
    })

  const save = async () => {
    setSaving(true)
    try {
      await updateAIActs({ mode, groups: sets })
      toast.success(t('mcp.acts.saved', 'Saved. It holds from the next call.'))
    } catch (err) {
      toast.error(getErrorMessage(err, t('mcp.acts.saveFailed', 'Could not save')))
    } finally {
      setSaving(false)
    }
  }

  const wayText = (g: ActGroup, way: ActWay): string => {
    switch (way) {
      case 'run':
        return t('mcp.acts.way.run', 'At once')
      case 'never':
        return t('mcp.acts.way.never', 'Not allowed')
      case 'ask':
        // No setting switches the question off for this kind.
        return g.allowed.includes('run')
          ? t('mcp.acts.way.ask', 'Asks first')
          : t('mcp.acts.way.alwaysAsk', 'Always asks')
    }
  }
  const list = (reads: boolean) => (
    <ul className="divide-y">
      {acts.groups
        .filter((g) => g.reads === reads)
        .map((g) => {
          const { name, hint } = groupText(g.group)
          // Read only ends every change, also one that was set differently.
          const blocked = mode === 'read_only' && !g.reads
          const way = blocked ? 'never' : (sets[g.group] ?? g.by_mode[mode])
          return (
            <li
              key={g.group}
              className="flex flex-col gap-2 py-3 sm:flex-row sm:items-center sm:justify-between"
            >
              <div className="min-w-0">
                <p className="text-body font-medium">{name}</p>
                {hint && <p className="text-muted-foreground text-cap">{hint}</p>}
              </div>
              <div className="shrink-0 sm:w-44">
                {g.allowed.length < 2 ? (
                  <p className="text-body">{wayText(g, way)}</p>
                ) : (
                  <Select
                    value={way}
                    onValueChange={(v) => choose(g, v as ActWay)}
                    disabled={!canEdit || saving || blocked}
                  >
                    <SelectTrigger className="w-full" aria-label={name}>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {g.allowed.map((w) => (
                        <SelectItem key={w} value={w}>
                          {wayText(g, w)}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                )}
              </div>
            </li>
          )
        })}
    </ul>
  )

  return (
    <>
      <fieldset disabled={!canEdit || saving} className="min-w-0 space-y-3">
        <OptionCards<ActMode>
          value={mode}
          onChange={setMode}
          labelledBy={PAGE_TITLE_ID}
          options={[
            {
              key: 'normal',
              label: t('mcp.acts.mode.normal', 'Ask before what is hard to take back'),
              hint: t(
                'mcp.acts.mode.normal.hint',
                'Reading, comments and requests happen at once.'
              ),
            },
            {
              key: 'ask_all',
              label: t('mcp.acts.mode.askAll', 'Ask before every change'),
              hint: t('mcp.acts.mode.askAll.hint', 'Reading happens at once.'),
            },
            {
              key: 'read_only',
              label: t('mcp.acts.mode.readOnly', 'Read only'),
              hint: t('mcp.acts.mode.readOnly.hint', 'Connected applications change nothing.'),
            },
          ]}
        />
        {triageConfirms && (
          <p className="text-body">
            {t(
              'mcp.acts.triageConfirms',
              'Not covered here: AI triage can confirm findings by itself in this organization.'
            )}{' '}
            <Link href="/settings/ai#ai-use-cases" className="text-primary hover:underline">
              {t('mcp.acts.triageConfirms.open', 'Change it under Use cases')}
            </Link>
          </p>
        )}
        <p className="text-muted-foreground text-cap">
          {t(
            'mcp.acts.floor',
            'Reporting fixes, scanning, deleting, sending data out and changing many at once always ask. Approving, passwords and administration are done here only.'
          )}
        </p>
      </fieldset>

      {acts.groups.length > 0 && (
        <Collapsible open={open} onOpenChange={setOpen} className="rounded-lg border">
          <CollapsibleTrigger className="text-body flex min-h-11 w-full items-center justify-between gap-3 px-4 py-2 text-start font-medium">
            <span className="min-w-0 flex-1">{t('mcp.acts.kinds', 'Kinds of work')}</span>
            <span className="text-muted-foreground text-cap font-normal">
              {different > 0
                ? t('mcp.acts.different', '{count} set differently', { count: different })
                : t('mcp.acts.asChosen', 'As chosen above')}
            </span>
            <ChevronDown
              className={cn('h-4 w-4 shrink-0 transition-transform', open && 'rotate-180')}
              aria-hidden
            />
          </CollapsibleTrigger>
          <CollapsibleContent className="space-y-4 border-t px-4 pt-4 pb-2">
            <section>
              <h2 className="text-muted-foreground text-cap">{t('mcp.acts.read', 'Read')}</h2>
              {list(true)}
            </section>
            <section>
              <h2 className="text-muted-foreground text-cap">{t('mcp.acts.change', 'Change')}</h2>
              {list(false)}
            </section>
          </CollapsibleContent>
        </Collapsible>
      )}

      {canEdit && (
        <SettingsSaveBar
          dirty={changes.length > 0}
          saving={saving}
          changes={changes}
          onSave={() => void save()}
          onDiscard={() => reset(acts)}
        />
      )}
    </>
  )
}
