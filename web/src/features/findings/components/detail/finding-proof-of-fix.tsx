'use client'

/**
 * Proof of fix: every way this finding's fix can be proven, in one block, one
 * row per method with its state and its own actions (the shared
 * ProofMethodList). The finding page and the finding drawer (also the
 * remediation task view) render it.
 *
 *   Proof of fix
 *   ◌ Not proven yet  Critical: needs a passing retest, or the checklist
 *                     signed off by someone other than the resolver.
 *   Retest  Recommended   ◌ Available       [Retest now] [Add check] [...]
 *   Re-runs exposed-admin-panel against this finding's target.
 *   Covered scan          ◌ Available       [Rescan]
 *   Evidence review       ◐ In progress: 2 of 3            [Open checklist]
 *   Reachability check    ○ Not available
 *   The asset has no network address.
 *
 * The rows come from the server's verification plan (GET
 * /findings/{id}/verification) and the finding's retests (GET
 * /findings/{id}/retests: can_retest, strategy, reason). The retest check
 * and the retest history open in a sheet (Details). Every action keeps its
 * gate: Retest now and Active check need findings:verify, Add check
 * findings:retest_checks:write, Import newer results findings:write,
 * assets:write and assets:import, Open checklist
 * ctem:verification_checklists:write, the Tenable.sc rescan scans:write. The
 * API is the authority on each; the transition engine alone decides whether a
 * resolve has the proof its risk tier needs (resolver is not verifier for a
 * critical finding).
 */

import { useState } from 'react'
import { useSWRConfig } from 'swr'
import {
  ClipboardCheck,
  Crosshair,
  FileUp,
  FlaskConical,
  PanelRightOpen,
  Radar,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { HealthStatus } from '@/components/ui/health-status'
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'
import { usePermissions } from '@/context/permission-provider'
import { useTranslation } from '@/context/i18n-provider'
import { DetailSectionBlock } from '@/features/shared/components/detail/detail-section-block'
import { DetailSection, DetailSections } from '@/features/shared/components/detail-sheet'
import {
  ProofMethodList,
  type ProofMethod,
  type ProofMethodAction,
} from '@/features/shared/components/proof-methods'
import { useSettleSignal } from '@/features/shared/components/settle-group'
import { TenableScanNowButton } from '@/features/integrations/components/scanners/tenable-scan-now'
import { isTenableSCFinding } from '@/features/integrations/lib/tenable-sc'
import { Permission } from '@/lib/permissions/constants'
import { toDisplayText } from '@/lib/untrusted-text'
import { ImportResultsDialog } from '../import-results-dialog'
import { RETESTABLE_STATUSES, type RetestMode } from '../../api/use-finding-retests'
import {
  planMethod,
  useFindingVerificationPlan,
  type VerificationMethod,
  type VerificationPlan,
} from '../../api/use-finding-verification'
import { findingTransitionsKey } from '../../api/use-finding-transitions'
import {
  RetestHistory,
  RetestSummary,
  retestButtonText,
  retestVerdict,
  retestWhy,
  useRetestControl,
  type RetestControl,
} from './finding-retest'
import { RetestCheckDetails } from './finding-retest-check'
import { RetestCheckEditorDialog } from './retest-check-editor-dialog'
import { SectionLoadError, isLoadFailure } from './section-load-error'
import {
  ChecklistDialog,
  methodHelp,
  methodLabel,
  methodReason,
  closeLine,
} from './verification-plan-text'

type Translate = ReturnType<typeof useTranslation>['t']

/** Items of the verification checklist (the editor's three boxes). */
const CHECKLIST_ITEMS = 3

export interface FindingProofOfFixProps {
  finding: {
    id: string
    toolName?: string
    ruleId?: string
    source?: string
    metadata?: Record<string, unknown>
    assets?: { id: string }[]
  }
  /** The finding's current status (the page's triage state). */
  status: string
  /** `block`: a block of the page's tab panel; `section`: a section of the drawer. */
  frame: 'block' | 'section'
  /** Opens the Validation tab, where a reachability check runs. */
  onOpenValidation?: () => void
}

export function FindingProofOfFix({
  finding,
  status,
  frame,
  onOpenValidation,
}: FindingProofOfFixProps) {
  const { t } = useTranslation()
  const { hasPermission } = usePermissions()
  const { mutate } = useSWRConfig()
  const {
    data: plan,
    error: planError,
    isLoading: planLoading,
    mutate: mutatePlan,
  } = useFindingVerificationPlan(finding.id)
  const rc = useRetestControl(finding.id)
  useSettleSignal(planLoading || rc.loading)

  const [confirmMode, setConfirmMode] = useState<RetestMode | 'default' | null>(null)
  const [checklistOpen, setChecklistOpen] = useState(false)
  const [importOpen, setImportOpen] = useState(false)
  const [addingCheck, setAddingCheck] = useState(false)
  const [detailsOpen, setDetailsOpen] = useState(false)

  const title = t('findings.detail.proofOfFix', 'Proof of fix')

  // A refusal stays hidden (no oracle); a real failure must not read as "nothing to prove".
  if (isLoadFailure(planError)) {
    return (
      <Frame frame={frame} title={title}>
        <SectionLoadError
          title={t('findings.verification.loadTitle', 'verification')}
          onRetry={() => void mutatePlan()}
        />
      </Frame>
    )
  }
  if (planLoading || rc.loading) return null

  const usablePlan = plan && !plan.external_workflow ? plan : undefined
  const open =
    !!usablePlan &&
    usablePlan.methods.length > 0 &&
    usablePlan.methods.some((m) => m.reason !== 'finding_closed')

  const rows = buildRows({
    t,
    hasPermission,
    finding,
    status,
    plan: usablePlan,
    open,
    rc,
    onOpenValidation,
    openConfirm: setConfirmMode,
    openChecklist: () => setChecklistOpen(true),
    openImport: () => setImportOpen(true),
    openAddCheck: () => setAddingCheck(true),
    openDetails: () => setDetailsOpen(true),
  })
  if (rows.length === 0) return null

  const secret = !!usablePlan?.methods.some((m) => m.kind === 'rotation_proof')

  return (
    <Frame frame={frame} title={title}>
      <div data-slot="finding-proof" className="space-y-4">
        {open && usablePlan && <ProofSummary plan={usablePlan} running={rc.running} t={t} />}
        <ProofMethodList
          methods={rows}
          label={t('findings.proof.methodsAria', 'Ways to prove the fix')}
          noPrimary={usablePlan?.proof_present}
        />
      </div>
      <ConfirmDialog
        open={confirmMode !== null}
        onOpenChange={(o) => !o && setConfirmMode(null)}
        title={
          confirmMode === 'active_check'
            ? t('findings.retestPanel.confirmActiveTitle', 'Run the active check now?')
            : t('findings.retestPanel.confirmTitle', 'Retest this finding now?')
        }
        desc={t(
          'findings.retestPanel.confirmDesc',
          "This sends scan traffic to the finding's target now. The result is added to the retest history, and a verified fix can move the finding."
        )}
        confirmText={t('findings.retestPanel.confirmButton', 'Send retest')}
        handleConfirm={() => {
          const mode = confirmMode ?? 'default'
          setConfirmMode(null)
          return rc.request(mode)
        }}
      />
      {checklistOpen && (
        <ChecklistDialog
          findingId={finding.id}
          secret={secret}
          onClose={() => setChecklistOpen(false)}
        />
      )}
      <ImportResultsDialog
        open={importOpen}
        onOpenChange={setImportOpen}
        onImported={() => {
          void mutatePlan()
          void mutate(findingTransitionsKey(finding.id))
        }}
      />
      <RetestCheckEditorDialog
        findingId={finding.id}
        open={addingCheck}
        onOpenChange={setAddingCheck}
        initial={null}
      />
      <Sheet open={detailsOpen} onOpenChange={setDetailsOpen}>
        <SheetContent className="w-full sm:max-w-lg" data-slot="retest-details">
          <SheetHeader>
            <SheetTitle>{t('findings.proof.retestDetails', 'Retest details')}</SheetTitle>
            <SheetDescription>
              {t(
                'findings.proof.retestDetailsDesc',
                "The finding's retest check and every retest of it."
              )}
            </SheetDescription>
          </SheetHeader>
          <SheetBody>
            <DetailSections>
              <RetestCheckDetails finding={finding} />
              <DetailSection
                title={t('findings.proof.retestResults', 'Retest results')}
                icon={RefreshCw}
              >
                <RetestHistory findingId={finding.id} list={rc.list} check={rc.check} />
              </DetailSection>
            </DetailSections>
          </SheetBody>
        </SheetContent>
      </Sheet>
    </Frame>
  )
}

function Frame({
  frame,
  title,
  children,
}: {
  frame: 'block' | 'section'
  title: string
  children: React.ReactNode
}) {
  return frame === 'block' ? (
    <DetailSectionBlock title={title}>{children}</DetailSectionBlock>
  ) : (
    <DetailSection title={title} icon={ShieldCheck}>
      {children}
    </DetailSection>
  )
}

/** The overall state and what closing takes, in one line. */
function ProofSummary({
  plan,
  running,
  t,
}: {
  plan: VerificationPlan
  running: boolean
  t: Translate
}) {
  const requirement = closeLine(t, plan)
  // A note-only close is "no proof needed", never "proven": nothing was proven.
  const overall =
    plan.requirement === 'note'
      ? {
          state: 'ok' as const,
          value: 'not_required',
          label: t('findings.proof.noProofNeeded', 'No proof needed'),
        }
      : plan.proof_present
        ? { state: 'ok' as const, value: 'proven', label: t('findings.proof.proven', 'Proven') }
        : running
          ? {
              state: 'run' as const,
              value: 'running',
              label: t('findings.proof.running', 'Retest running'),
            }
          : {
              state: 'queued' as const,
              value: 'not_proven',
              label: t('findings.proof.notProven', 'Not proven yet'),
            }
  return (
    <p
      data-slot="proof-summary"
      data-tier={plan.tier}
      className="flex flex-wrap items-baseline gap-x-3 gap-y-1 text-sm"
    >
      <HealthStatus state={overall.state} label={overall.label} value={overall.value} />
      {requirement && <span className="min-w-0 text-muted-foreground">{requirement}</span>}
    </p>
  )
}

interface BuildArgs {
  t: Translate
  hasPermission: (p: string) => boolean
  finding: FindingProofOfFixProps['finding']
  status: string
  plan?: VerificationPlan
  open: boolean
  rc: RetestControl
  onOpenValidation?: () => void
  openConfirm: (mode: RetestMode | 'default') => void
  openChecklist: () => void
  openImport: () => void
  openAddCheck: () => void
  openDetails: () => void
}

function buildRows(a: BuildArgs): ProofMethod[] {
  const rows: ProofMethod[] = []
  const retest = retestRow(a)
  if (retest) rows.push(retest)
  if (!a.open || !a.plan) return rows

  const plan = a.plan
  // One checklist serves both: a secret records its rotation in it.
  const checklistKind = planMethod(plan, 'rotation_proof')?.available
    ? 'rotation_proof'
    : 'evidence_review'
  for (const m of plan.methods) {
    if (m.kind === 'retest') continue
    if (m.kind === 'evidence_review' || m.kind === 'rotation_proof') {
      rows.push(checklistRow(a, plan, m, m.kind === checklistKind))
    } else if (m.kind === 'covered_scan') {
      rows.push(coveredScanRow(a, m))
    } else if (m.kind === 'safe_check') {
      rows.push(safeCheckRow(a, m))
    }
  }
  return rows
}

function unavailable(t: Translate, m: VerificationMethod, name: string): ProofMethod {
  return {
    key: m.kind,
    name,
    state: 'unavailable',
    why: methodReason(t, m.reason),
    recommended: m.recommended,
  }
}

function retestRow(a: BuildArgs): ProofMethod | null {
  const { t, hasPermission, finding, status, plan, open, rc } = a
  const planRetest = planMethod(plan, 'retest')
  const reason = rc.reason ?? planRetest?.reason
  const explain =
    !rc.retestable && !!reason && finding.source !== 'pentest' && RETESTABLE_STATUSES.has(status)
  if (!rc.retestable && rc.list.length === 0 && !explain && !(open && planRetest)) return null

  const mayVerify = hasPermission('findings:verify')
  const canWriteCheck = hasPermission(Permission.FindingsRetestChecksWrite)
  const canReimport =
    reason === 'reimport_to_verify' &&
    hasPermission('findings:write') &&
    hasPermission('assets:write') &&
    hasPermission('assets:import')
  const name = methodLabel(t, 'retest')
  const checkName = rc.check ? toDisplayText(rc.check.template_name, 200) : undefined

  // A result counts only while it is newer than the last sighting or reopen.
  const stale = !!plan?.evidence.retest && !plan.evidence.retest.fresh
  const verdict = retestVerdict(rc.latest)
  let state: ProofMethod['state']
  if (verdict === 'running') state = 'running'
  else if ((verdict === 'passed' || verdict === 'failed') && !stale) state = verdict
  else if (rc.retestable) state = 'available'
  else state = 'unavailable'

  const closed = !!plan && !open
  let why: string
  if (finding.source === 'pentest' && !rc.retestable)
    why = t('findings.proof.pentestRetest', "The campaign's testers retest it.")
  else if (state !== 'unavailable') why = retestWhy(t, rc.strategy, checkName, finding.ruleId)
  else if (closed) why = methodReason(t, 'finding_closed')
  else why = methodReason(t, reason ?? 'not_eligible')

  const detail: React.ReactNode[] = []
  if (rc.latest && rc.latest.status !== 'pending') {
    detail.push(
      <p key="last">
        <RetestSummary retest={rc.latest} />
      </p>
    )
  }
  if (stale && rc.latest) {
    detail.push(
      <p key="stale">
        {t(
          'findings.verification.stale',
          'Older than the last time the finding was seen or reopened, so it does not count.'
        )}
      </p>
    )
  }
  if (rc.check?.approval?.required && !rc.check.approval.approved) {
    detail.push(
      <p key="approval">
        {t(
          'findings.proof.checkAwaitsApproval',
          'The retest check {name} awaits approval by a second person.',
          { name: checkName ?? '' }
        )}
      </p>
    )
  }

  const runningReason = rc.running
    ? t('findings.proof.retestRunningReason', 'A retest is running')
    : undefined
  const actions: ProofMethodAction[] = []
  if (rc.retestable && mayVerify) {
    const button = retestButtonText(t, rc.strategy, rc.check?.template_name, finding.ruleId)
    actions.push({
      id: 'retest',
      label: button.label,
      title: button.title,
      icon: RefreshCw,
      main: true,
      busy: rc.busy && !rc.running,
      disabledReason: runningReason,
      onSelect: () => a.openConfirm('default'),
    })
  }
  if (canReimport) {
    actions.push({
      id: 'import',
      label: t('findings.verification.reimport', 'Import newer results'),
      icon: FileUp,
      main: true,
      onSelect: a.openImport,
    })
  }
  // A check cannot verify a leaked secret (rotation does), so it is not offered there.
  if (canWriteCheck && !rc.check && open && reason !== 'secret_needs_rotation') {
    actions.push({
      id: 'add-check',
      label: t('findings.retestCheck.add', 'Add check'),
      title: t(
        'findings.proof.addCheckTitle',
        'Attach a nuclei template or an HTTP assertion that re-checks this finding'
      ),
      icon: FlaskConical,
      onSelect: a.openAddCheck,
    })
  }
  if (rc.check || rc.list.length > 0) {
    actions.push({
      id: 'details',
      label: t('findings.proof.details', 'Details'),
      title: t('findings.proof.detailsTitle', 'The retest check and every retest of it'),
      icon: PanelRightOpen,
      onSelect: a.openDetails,
    })
  }
  if (rc.activeCheck?.available && mayVerify) {
    actions.push({
      id: 'active-check',
      label: t('findings.retestPanel.activeCheck', 'Active check'),
      title: t(
        'findings.retestPanel.activeCheckTitle',
        'Optional: run the installed check {template} against the target',
        { template: rc.activeCheck.template }
      ),
      icon: Crosshair,
      disabledReason: runningReason,
      onSelect: () => a.openConfirm('active_check'),
    })
  }

  return {
    key: 'retest',
    name,
    state,
    why,
    detail: detail.length > 0 ? detail : undefined,
    recommended: planRetest?.recommended,
    actions,
  }
}

function coveredScanRow(a: BuildArgs, m: VerificationMethod): ProofMethod {
  const { t, finding } = a
  const name = methodLabel(t, m.kind)
  const assetId = finding.assets?.[0]?.id
  // A Tenable.sc finding's asset can be rescanned now through the connector
  // (also when a person confirms the close): shown only to a user with
  // scans:write and a connector to scan with.
  const row: ProofMethod = m.available
    ? {
        key: m.kind,
        name,
        state: 'available',
        why: methodHelp(t, m.kind),
        recommended: m.recommended,
      }
    : unavailable(t, m, name)
  return {
    ...row,
    extra:
      isTenableSCFinding(finding) && assetId ? (
        <TenableScanNowButton
          assetIds={[assetId]}
          label={t('findings.tenableRescan.now', 'Rescan')}
          title={t(
            'findings.tenableRescan.nowTitle',
            "Scan this finding's asset now through the Tenable.sc connector"
          )}
        />
      ) : undefined,
  }
}

function checklistRow(
  a: BuildArgs,
  plan: VerificationPlan,
  m: VerificationMethod,
  holdsChecklist: boolean
): ProofMethod {
  const { t, hasPermission } = a
  const name = methodLabel(t, m.kind)
  if (!m.available) return unavailable(t, m, name)
  const row: ProofMethod = {
    key: m.kind,
    name,
    state: 'available',
    why: methodHelp(t, m.kind),
    recommended: m.recommended,
  }
  if (!holdsChecklist) return row

  const cl = plan.evidence.checklist
  const detail: React.ReactNode[] = []
  if (cl.state === 'complete' && cl.fresh) {
    row.state = 'passed'
    row.stateLabel = t('findings.proof.signedOff', 'Signed off')
  } else if (cl.state === 'in_progress') {
    const done = Math.max(0, CHECKLIST_ITEMS - (cl.incomplete?.length ?? CHECKLIST_ITEMS))
    row.state = 'running'
    row.stateLabel = t('findings.proof.checklistProgress', 'In progress: {done} of {total}', {
      done,
      total: CHECKLIST_ITEMS,
    })
  } else if (cl.state === 'complete') {
    detail.push(
      <p key="stale">
        {t(
          'findings.verification.stale',
          'Older than the last time the finding was seen or reopened, so it does not count.'
        )}
      </p>
    )
  } else {
    row.stateLabel = t('findings.verification.checklistState.none', 'Not started')
  }
  if (cl.completed_by_caller && plan.second_person_required) {
    detail.push(
      <p key="second" className="text-warning" data-slot="proof-second-person">
        {t(
          'findings.verification.youCompleted',
          'You completed the checklist, so another person must resolve this finding.'
        )}
      </p>
    )
  }
  if (detail.length > 0) row.detail = detail
  if (hasPermission('ctem:verification_checklists:write')) {
    row.actions = [
      {
        id: 'checklist',
        label: t('findings.proof.openChecklist', 'Open checklist'),
        icon: ClipboardCheck,
        main: true,
        onSelect: a.openChecklist,
      },
    ]
  }
  return row
}

function safeCheckRow(a: BuildArgs, m: VerificationMethod): ProofMethod {
  const { t, onOpenValidation } = a
  const name = methodLabel(t, m.kind)
  if (!m.available) return unavailable(t, m, name)
  return {
    key: m.kind,
    name,
    state: 'available',
    why: methodHelp(t, m.kind),
    recommended: m.recommended,
    actions: onOpenValidation
      ? [
          {
            id: 'validation',
            label: t('findings.proof.openValidation', 'Open validation'),
            icon: Radar,
            onSelect: onOpenValidation,
          },
        ]
      : undefined,
  }
}
