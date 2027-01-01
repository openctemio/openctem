/**
 * The Proof of fix block renders the server's verification plan and the
 * finding's retests as one list, one row per method:
 * - the risk tier's requirement in plain words, with the overall state
 * - each row's state is one of Available, Not available (with the reason),
 *   In progress, Passed, Failed; the recommended method comes first
 * - each method's own actions sit in its row (Import newer results and Add
 *   check on Retest, Open checklist on Evidence review), each behind its
 *   permission; one primary button for the block
 * - the checklist editor saves through the API; the completer is told
 *   another person must resolve (resolver is not verifier)
 * - a load failure shows Retry, a refusal shows nothing (no oracle)
 * - on a phone the rows stack and secondary actions go to the shared menu
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { ApiClientError } from '@/lib/api/error-handler'
import { FindingProofOfFix } from '../finding-proof-of-fix'
import type { VerificationPlan } from '../../../api/use-finding-verification'
import type { FindingRetest } from '../../../api/use-finding-retests'

let mockPlan: VerificationPlan | undefined
let mockError: unknown
const mockMutate = vi.fn()
let mockHasPermission = (_: string) => true
const mockSave = vi.fn()
let mockRetests: Partial<FindingRetest>[] = []
let mockRetestExtra: Record<string, unknown> = {}
let mockCheck: Record<string, unknown> | null = null
let mockMobile = false

vi.mock('../../../api/use-finding-verification', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../api/use-finding-verification')>()
  return {
    ...real,
    useFindingVerificationPlan: () => ({
      data: mockPlan,
      error: mockError,
      mutate: mockMutate,
      isLoading: false,
    }),
    useVerificationChecklist: () => ({
      data: {
        id: 'c-1',
        finding_id: 'f-1',
        exposure_cleared: false,
        evidence_attached: false,
        register_updated: false,
        notes: '',
        is_complete: false,
      },
      isLoading: false,
    }),
    saveVerificationChecklist: (...args: unknown[]) => mockSave(...args),
  }
})

vi.mock('../../../api/use-finding-retests', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../api/use-finding-retests')>()
  return {
    ...real,
    useFindingRetests: () => ({
      data: { data: mockRetests, can_retest: false, ...mockRetestExtra },
      isLoading: false,
    }),
    useRequestRetest: () => ({ trigger: vi.fn(), isMutating: false }),
  }
})

vi.mock('../../../api/use-finding-retest-check', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../api/use-finding-retest-check')>()
  return {
    ...real,
    useFindingRetestCheck: () => ({ data: { check: mockCheck }, isLoading: false }),
  }
})

vi.mock('@/hooks/use-mobile', async (importOriginal) => {
  const real = await importOriginal<typeof import('@/hooks/use-mobile')>()
  return { ...real, useIsMobile: () => mockMobile }
})

vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({ hasPermission: (p: string) => mockHasPermission(p) }),
}))

vi.mock('swr', async (importOriginal) => {
  const real = await importOriginal<typeof import('swr')>()
  return { ...real, useSWRConfig: () => ({ mutate: vi.fn() }) }
})

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

vi.mock('../../import-results-dialog', () => ({
  ImportResultsDialog: ({ open }: { open: boolean }) =>
    open ? <div data-testid="import-results-dialog" /> : null,
}))

vi.mock('../retest-check-editor-dialog', () => ({
  RetestCheckEditorDialog: ({ open }: { open: boolean }) =>
    open ? <div data-testid="retest-check-editor" /> : null,
}))

const tenable = vi.hoisted(() => ({ reads: 0 }))
vi.mock('@/features/integrations/components/scanners/tenable-scan-now', () => ({
  TenableScanNowButton: ({ label, assetIds }: { label: string; assetIds: string[] }) => {
    tenable.reads += 1
    return (
      <button type="button" data-asset-ids={assetIds.join(',')}>
        {label}
      </button>
    )
  },
}))

const finding = { id: 'f-1', toolName: 'nuclei', ruleId: 'exposed-admin-panel' }

function Block(props: { status?: string; finding?: typeof finding & Record<string, unknown> }) {
  return (
    <FindingProofOfFix
      finding={props.finding ?? finding}
      status={props.status ?? 'confirmed'}
      frame="block"
      onOpenValidation={vi.fn()}
    />
  )
}

const row = (kind: string) =>
  document.querySelector(`[data-slot="proof-method"][data-method="${kind}"]`) as HTMLElement

const secretPlan = (over: Partial<VerificationPlan> = {}): VerificationPlan => ({
  finding_id: 'f-1',
  status: 'confirmed',
  tier: 'critical',
  requirement: 'second_person_or_retest',
  second_person_required: true,
  proof_present: false,
  methods: [
    { kind: 'rotation_proof', available: true, recommended: true, counts_as_proof: true },
    { kind: 'evidence_review', available: true, counts_as_proof: true },
    { kind: 'retest', available: false, counts_as_proof: true, reason: 'secret_needs_rotation' },
    {
      kind: 'covered_scan',
      available: false,
      counts_as_proof: true,
      automatic: true,
      reason: 'absence_not_proof_for_secrets',
    },
    { kind: 'safe_check', available: false, counts_as_proof: false, reason: 'not_for_secrets' },
  ],
  evidence: { checklist: { state: 'none', fresh: false } },
  ...over,
})

// The owner's case: a critical dependency finding imported from a scan report.
const dependencyPlan = (over: Partial<VerificationPlan> = {}): VerificationPlan => ({
  finding_id: 'f-1',
  status: 'confirmed',
  tier: 'critical',
  requirement: 'second_person_or_retest',
  second_person_required: true,
  proof_present: false,
  methods: [
    { kind: 'retest', available: false, counts_as_proof: true, reason: 'reimport_to_verify' },
    {
      kind: 'covered_scan',
      available: true,
      recommended: true,
      counts_as_proof: true,
      automatic: true,
    },
    { kind: 'evidence_review', available: true, counts_as_proof: true },
    {
      kind: 'safe_check',
      available: false,
      counts_as_proof: false,
      reason: 'asset_not_network_addressable',
    },
  ],
  evidence: { checklist: { state: 'none', fresh: false } },
  ...over,
})

function retest(over: Partial<FindingRetest>): Partial<FindingRetest> {
  return {
    id: 'r-1',
    finding_id: 'f-1',
    trigger: 'manual',
    status: 'completed',
    prior_status: 'confirmed',
    created_at: '2026-10-03T00:00:00Z',
    ...over,
  }
}

describe('FindingProofOfFix', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    mockHasPermission = () => true
    mockError = undefined
    mockPlan = secretPlan()
    mockRetests = []
    mockRetestExtra = {}
    mockCheck = null
    mockMobile = false
    tenable.reads = 0
    mockSave.mockResolvedValue({ is_complete: true })
  })

  afterEach(() => {
    mockMobile = false
  })

  it('says a person decides while a close waits, never Not available', () => {
    mockPlan = dependencyPlan({
      methods: [
        {
          kind: 'covered_scan',
          available: true,
          counts_as_proof: true,
          automatic: true,
          reason: 'close_waits_for_person',
        },
      ],
    })
    render(<Block />)
    expect(row('covered_scan')).toHaveAttribute('data-state', 'available')
    expect(
      within(row('covered_scan')).getByText('A scan no longer found it. A person decides.')
    ).toBeInTheDocument()
  })

  it('states the requirement in plain words with the overall state', () => {
    render(<Block />)
    const summary = document.querySelector('[data-slot="proof-summary"]') as HTMLElement
    expect(summary).toHaveTextContent(
      'To close: a passing retest, or a checklist another person signs.'
    )
    expect(within(summary).getByText('Not proven yet')).toBeInTheDocument()
    expect(document.body.textContent).not.toMatch(/ · /)
  })

  it('says no proof is needed, never Proven, when a note closes it', () => {
    // The organization lets a note close even a critical finding.
    mockPlan = dependencyPlan({ requirement: 'note', proof_present: true })
    render(<Block />)
    const summary = document.querySelector('[data-slot="proof-summary"]') as HTMLElement
    expect(within(summary).getByText('No proof needed')).toBeInTheDocument()
    expect(summary).toHaveTextContent('A note is enough to close it.')
    expect(summary).not.toHaveTextContent(/Proven|Critical/)
  })

  it('reads Proven, with no primary button, once the proof is recorded', () => {
    mockPlan = dependencyPlan({
      proof_present: true,
      evidence: {
        checklist: { state: 'complete', fresh: true, completed_at: '2026-10-20T00:00:00Z' },
      },
    })
    render(<Block />)
    expect(screen.getByText('Proven')).toBeInTheDocument()
    expect(document.querySelector('[data-slot="proof-summary"]')).toHaveTextContent(
      'Ready to close.'
    )
    expect(row('evidence_review')).toHaveAttribute('data-state', 'passed')
    expect(within(row('evidence_review')).getByText('Signed off')).toBeInTheDocument()
    expect(document.querySelector('[data-primary="true"]')).toBeNull()
  })

  it('shows one row per method, each with its state and the reason when not available', () => {
    render(<Block />)
    const rows = document.querySelectorAll('[data-slot="proof-method"]')
    expect(rows).toHaveLength(5)
    // The recommended method comes first, unavailable ones last.
    expect(rows[0]).toHaveAttribute('data-method', 'rotation_proof')
    expect(within(rows[0] as HTMLElement).getByText('Recommended')).toBeInTheDocument()
    expect(rows[1]).toHaveAttribute('data-method', 'evidence_review')
    for (const kind of ['retest', 'covered_scan', 'safe_check']) {
      expect(row(kind)).toHaveAttribute('data-state', 'unavailable')
      expect(within(row(kind)).getByText('Not available')).toBeInTheDocument()
    }
    expect(
      within(row('retest')).getByText(
        'A leaked secret is verified by rotating it, not by a re-check.'
      )
    ).toBeInTheDocument()
    expect(
      within(row('covered_scan')).getByText('A secret stays valid after it is removed from code.')
    ).toBeInTheDocument()
    expect(
      within(row('safe_check')).getByText('Reachability says nothing about a leaked secret.')
    ).toBeInTheDocument()
  })

  it("puts each method's actions in its own row (the owner's dependency case)", async () => {
    mockPlan = dependencyPlan()
    render(<Block />)
    // Retest: not available, with the reason, and the way to re-check it in the row.
    const retestRow = row('retest')
    expect(retestRow).toHaveAttribute('data-state', 'unavailable')
    expect(within(retestRow).getByText(/import a newer report of the same scan/)).toBeTruthy()
    expect(within(retestRow).getByRole('button', { name: /Import newer results/ })).toBeTruthy()
    expect(within(retestRow).getByRole('button', { name: /Add check/ })).toBeTruthy()
    expect(within(retestRow).queryByRole('button', { name: /Retest now/ })).toBeNull()
    // Covered scan first (recommended), available, closes on its own.
    expect(document.querySelector('[data-slot="proof-method"]')).toHaveAttribute(
      'data-method',
      'covered_scan'
    )
    expect(row('covered_scan')).toHaveAttribute('data-state', 'available')
    // Evidence review: the checklist and its progress.
    const evidence = row('evidence_review')
    expect(within(evidence).getByText('Not started')).toBeInTheDocument()
    expect(within(evidence).getByRole('button', { name: /Open checklist/ })).toBeTruthy()
    // Reachability: the reason.
    expect(within(row('safe_check')).getByText('The asset has no network address.')).toBeTruthy()
    // One primary: the first method that moves the proof (Import newer results).
    const primaries = document.querySelectorAll('[data-primary="true"]')
    expect(primaries).toHaveLength(1)
    expect(primaries[0]).toHaveAttribute('data-action', 'import')

    await userEvent.click(within(retestRow).getByRole('button', { name: /Import newer results/ }))
    expect(screen.getByTestId('import-results-dialog')).toBeInTheDocument()
    await userEvent.click(within(retestRow).getByRole('button', { name: /Add check/ }))
    expect(screen.getByTestId('retest-check-editor')).toBeInTheDocument()
  })

  it('hides each action without its permission and keeps the row', () => {
    mockPlan = dependencyPlan()
    mockHasPermission = (p) =>
      ![
        'assets:import',
        'findings:retest_checks:write',
        'ctem:verification_checklists:write',
      ].includes(p)
    render(<Block />)
    expect(screen.queryByRole('button', { name: /Import newer results/ })).toBeNull()
    expect(screen.queryByRole('button', { name: /Add check/ })).toBeNull()
    expect(screen.queryByRole('button', { name: /Open checklist/ })).toBeNull()
    expect(within(row('retest')).getByText(/import a newer report/)).toBeTruthy()
    expect(within(row('evidence_review')).getByText('Not started')).toBeTruthy()
  })

  it('shows no re-import for a person-reported finding', () => {
    mockPlan = secretPlan({
      methods: [
        { kind: 'retest', available: false, counts_as_proof: true, reason: 'no_automatic_retest' },
        { kind: 'evidence_review', available: true, counts_as_proof: true },
      ],
    })
    render(<Block />)
    expect(screen.getByText(/A person reported this finding/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Import newer results/ })).not.toBeInTheDocument()
  })

  it('shows a passing retest as Passed and a failing one as Failed', () => {
    mockPlan = dependencyPlan({
      evidence: {
        retest: { outcome: 'confirmed_fixed', fresh: true },
        checklist: { state: 'none', fresh: false },
      },
    })
    mockRetestExtra = { can_retest: true }
    mockRetests = [retest({ outcome: 'confirmed_fixed', result_status: 'confirmed' })]
    const { unmount } = render(<Block />)
    expect(row('retest')).toHaveAttribute('data-state', 'passed')
    expect(within(row('retest')).getByText('Passed')).toBeInTheDocument()
    expect(
      within(row('retest')).getByText('Verified fixed, awaiting confirmation')
    ).toBeInTheDocument()
    unmount()

    mockRetests = [retest({ outcome: 'still_vulnerable' })]
    mockPlan = dependencyPlan({
      evidence: {
        retest: { outcome: 'still_vulnerable', fresh: true },
        checklist: { state: 'none', fresh: false },
      },
    })
    render(<Block />)
    expect(row('retest')).toHaveAttribute('data-state', 'failed')
    expect(within(row('retest')).getByText('Failed')).toBeInTheDocument()
  })

  it('does not count a retest older than the last sighting', () => {
    mockPlan = dependencyPlan({
      evidence: {
        retest: { outcome: 'confirmed_fixed', fresh: false },
        checklist: { state: 'none', fresh: false },
      },
    })
    mockRetestExtra = { can_retest: true }
    mockRetests = [retest({ outcome: 'confirmed_fixed' })]
    render(<Block />)
    expect(row('retest')).toHaveAttribute('data-state', 'available')
    expect(within(row('retest')).getByText(/so it does not count/)).toBeInTheDocument()
  })

  it('shows a running retest as In progress with Retest now off and its reason', () => {
    mockPlan = dependencyPlan()
    mockRetestExtra = { can_retest: true }
    mockRetests = [retest({ status: 'pending' })]
    render(<Block />)
    expect(row('retest')).toHaveAttribute('data-state', 'running')
    expect(screen.getByText('Retest running')).toBeInTheDocument()
    const button = within(row('retest')).getByRole('button', { name: /Retest now/ })
    expect(button).toBeDisabled()
    // The reason sits on a focusable wrapper (a disabled button gets no hover or focus).
    expect(button.parentElement).toHaveAttribute('tabindex', '0')
  })

  it('opens the retest details sheet with the history', async () => {
    mockPlan = dependencyPlan()
    mockRetestExtra = { can_retest: true }
    mockRetests = [retest({ outcome: 'inconclusive', reason_code: 'unreachable' })]
    render(<Block />)
    await userEvent.click(within(row('retest')).getByRole('button', { name: /Details/ }))
    const sheet = await screen.findByRole('dialog')
    expect(within(sheet).getByText('Retest details')).toBeInTheDocument()
    expect(within(sheet).getByText('Inconclusive: target unreachable')).toBeInTheDocument()
  })

  it('counts the checklist progress', () => {
    mockPlan = dependencyPlan({
      evidence: {
        checklist: { state: 'in_progress', incomplete: ['register_updated'], fresh: false },
      },
    })
    render(<Block />)
    expect(row('evidence_review')).toHaveAttribute('data-state', 'running')
    expect(within(row('evidence_review')).getByText('In progress: 2 of 3')).toBeInTheDocument()
  })

  it('saves the checklist through the API', async () => {
    const user = userEvent.setup()
    render(<Block />)
    await user.click(screen.getByRole('button', { name: /Open checklist/ }))
    for (const box of screen.getAllByRole('checkbox')) await user.click(box)
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(mockSave).toHaveBeenCalledWith(
      'f-1',
      expect.objectContaining({
        exposure_cleared: true,
        evidence_attached: true,
        register_updated: true,
      })
    )
  })

  it('puts the checklist on rotation proof for a secret, once', () => {
    render(<Block />)
    expect(
      within(row('rotation_proof')).getByRole('button', { name: /Open checklist/ })
    ).toBeTruthy()
    expect(within(row('evidence_review')).queryByRole('button')).toBeNull()
  })

  it('tells the completer that another person must resolve', () => {
    mockPlan = secretPlan({
      proof_present: true,
      evidence: {
        checklist: {
          state: 'complete',
          fresh: true,
          completed_by: 'u-1',
          completed_at: '2026-10-20T00:00:00Z',
          completed_by_caller: true,
        },
      },
    })
    render(<Block />)
    expect(screen.getByText(/another person must resolve this finding/)).toBeInTheDocument()
  })

  it('renders nothing for a pentest finding without retests, or a closed one', () => {
    mockPlan = secretPlan({ external_workflow: 'pentest', methods: [] })
    const { container, rerender } = render(<Block />)
    expect(container).toBeEmptyDOMElement()
    mockPlan = secretPlan({
      methods: [
        {
          kind: 'evidence_review',
          available: false,
          counts_as_proof: true,
          reason: 'finding_closed',
        },
      ],
    })
    rerender(<Block status="resolved" />)
    expect(container).toBeEmptyDOMElement()
  })

  it("keeps a closed finding's retest history, saying it is closed", () => {
    mockPlan = secretPlan({
      methods: [
        { kind: 'retest', available: false, counts_as_proof: true, reason: 'finding_closed' },
      ],
    })
    mockRetests = [retest({ outcome: 'inconclusive' })]
    render(<Block status="resolved" />)
    expect(document.querySelectorAll('[data-slot="proof-method"]')).toHaveLength(1)
    expect(within(row('retest')).getByText('The finding is closed.')).toBeInTheDocument()
    expect(document.querySelector('[data-slot="proof-summary"]')).toBeNull()
  })

  it('shows an error row with Retry when the plan fails to load', async () => {
    mockPlan = undefined
    mockError = new ApiClientError('boom', 'INTERNAL', 500)
    render(<Block />)
    expect(screen.getByTestId('section-load-error')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(mockMutate).toHaveBeenCalledTimes(1)
  })

  it('stays hidden for a 404 refusal (no oracle)', () => {
    mockPlan = undefined
    mockError = new ApiClientError('nope', 'NOT_FOUND', 404)
    const { container } = render(<Block />)
    expect(container).toBeEmptyDOMElement()
  })

  it("offers a Tenable.sc rescan of the finding's asset on the covered scan row only", () => {
    mockPlan = dependencyPlan()
    const { unmount } = render(
      <Block finding={{ ...finding, toolName: 'tenable_sc', assets: [{ id: 'asset-1' }] }} />
    )
    expect(within(row('covered_scan')).getByRole('button', { name: 'Rescan' })).toHaveAttribute(
      'data-asset-ids',
      'asset-1'
    )
    unmount()
    tenable.reads = 0
    render(<Block />)
    expect(screen.queryByRole('button', { name: 'Rescan' })).toBeNull()
    // Another tool's finding never asks for the connector list.
    expect(tenable.reads).toBe(0)
  })

  it('opens the Validation tab from the reachability row', async () => {
    const onOpenValidation = vi.fn()
    mockPlan = dependencyPlan({
      methods: [{ kind: 'safe_check', available: true, counts_as_proof: false }],
    })
    render(
      <FindingProofOfFix
        finding={finding}
        status="confirmed"
        frame="section"
        onOpenValidation={onOpenValidation}
      />
    )
    expect(row('safe_check')).toHaveAttribute('data-state', 'available')
    await userEvent.click(screen.getByRole('button', { name: /Open validation/ }))
    expect(onOpenValidation).toHaveBeenCalledTimes(1)
  })

  it('on a phone keeps the primary as a button and folds the rest into one menu', () => {
    mockMobile = true
    mockPlan = dependencyPlan({
      methods: [
        { kind: 'retest', available: true, counts_as_proof: true },
        { kind: 'evidence_review', available: true, counts_as_proof: true },
      ],
    })
    mockRetestExtra = { can_retest: true }
    mockRetests = [retest({ outcome: 'inconclusive', reason_code: 'unreachable' })]
    render(<Block />)
    const retestRow = row('retest')
    expect(within(retestRow).getByRole('button', { name: /Retest now/ })).toHaveAttribute(
      'data-primary',
      'true'
    )
    // Add check and Details sit in the shared menu (a bottom sheet when it does not fit).
    expect(within(retestRow).queryByRole('button', { name: /^Add check/ })).toBeNull()
    expect(within(retestRow).queryByRole('button', { name: /^Details/ })).toBeNull()
    expect(within(retestRow).getByRole('button', { name: 'Actions for Retest' })).toBeTruthy()
  })

  it('on a desktop shows the first three actions of a row inline', () => {
    mockPlan = dependencyPlan({
      methods: [{ kind: 'retest', available: true, counts_as_proof: true }],
    })
    mockRetestExtra = { can_retest: true }
    mockRetests = [retest({ outcome: 'inconclusive', reason_code: 'unreachable' })]
    render(<Block />)
    const retestRow = row('retest')
    for (const name of [/Retest now/, /Add check/, /Details/]) {
      expect(within(retestRow).getByRole('button', { name })).toBeTruthy()
    }
  })
})
