/**
 * The reason codes the server writes on a finding's timeline, in words. A code
 * not listed here shows nothing; a sentence a person typed is shown as it is.
 * `activity-sentences.test.ts` reads the server's sources and fails when it
 * writes a code that has no sentence.
 */
import { ALL_CLOSURE_REASONS, closureReasonLabel } from './closure'
import type { ActivityT } from './finding-activity-items'

export const ACTIVITY_REASONS: Record<string, string> = {
  acceptance_end_default: 'The acceptance had no end date, so it got the default one',
  acceptance_exceeds_cap: 'The acceptance is longer than the policy allows',
  acceptance_expired: 'The risk acceptance reached its end date',
  acceptance_request_ended: 'The request for a risk acceptance reached its end date',
  advisory_updated: 'The advisory no longer lists this version',
  another_tool_sees: 'Another tool still reports it',
  asset_merge: 'Two records of the same asset were merged',
  assigned_to_owner: 'Assigned to the owner of the asset',
  assigned_to_secondary_owner: 'Assigned to the second owner of the asset',
  auto_close_not_fixed: 'The automatic closing was wrong: it is not fixed',
  auto_correlation_off: 'Automatic linking of findings was turned off',
  back_in_scope: 'The asset is in scope again',
  branch_expired: 'The branch has expired',
  canceled: 'The task was canceled',
  canonical_deleted: 'The finding it duplicates was deleted',
  check_not_sent: 'The sensor could not send the check, so the scan does not show a fix',
  check_unanswered: 'The check got no answer, so the scan does not show a fix',
  close_undone:
    'An automatic close was undone in the last 30 days, so it stays open until a scan reports that this check got an answer',
  checks_changed: 'The scan was told to run other checks, so it does not show a fix',
  checks_unknown: 'It is not known which checks ran, so the scan does not show a fix',
  closed_by_fixer: 'Closed by the person who fixed it',
  closure_proposal_confirmed: 'Closing was confirmed',
  compliance_check_passed: 'The check passed',
  compliance_policy: 'The deadline follows the policy for compliance findings',
  dast_identity_repair: 'The same finding was recorded twice',
  decision_overdue: 'Nobody decided in time',
  decision_restored: 'An earlier decision applies again',
  detached: 'Taken out of the task',
  duplicate_link_missing: 'It was marked as a duplicate, but the other finding is not known',
  fewer_scans: 'Fewer scans ran than when it was last reported',
  finding_moved: 'The finding had changed in the meantime',
  fix_applied: 'A fix was reported',
  fix_rejected: 'The fix was not accepted',
  fix_rejected_by_filter: 'The fix was not accepted',
  fixed_on_every_protected_branch: 'Fixed on every protected branch',
  ioc_match: 'A known sign of an attack matched',
  issue_deleted: 'The ticket was deleted',
  kev_cap: 'The vulnerability is known to be exploited',
  license_policy: 'The license policy decided',
  location_merge: 'The same finding was recorded for two places',
  location_merge_reverted: 'The merge of two places was taken back',
  manual: 'Decided by a person',
  matched_again: 'The software matches the vulnerability again',
  material_change: 'What the decision was based on has changed',
  material_change_accepted: 'What the accepted risk was based on has changed',
  material_change_single_person: 'What one person decided on has changed',
  maybe_same: 'It may be the same as another finding',
  merged: 'The task was merged with another',
  moved: 'Moved to another task',
  no_longer_correlated: 'The two findings no longer belong together',
  not_found_in_full_scan: 'A full scan no longer found it',
  not_found_on_rescan: 'A new scan no longer found it',
  not_in_full_coverage_import: 'The complete import no longer contains it',
  not_in_scan_file: 'The scan file no longer contains it',
  not_observed: 'Not seen in recent scans. This does not mean it is fixed',
  platform_correction: 'A fault of the platform had moved it; the date it had before is back',
  platform_correction_reverted: 'The correction of a platform fault was taken back',
  primary_not_open: 'The finding it was linked to is no longer open',
  primary_not_seen: 'The finding it was linked to is no longer seen',
  priority_raised: 'The priority went up',
  proof_contradicts: 'New proof speaks against the decision',
  reclassification_undone: 'The move to exposures was taken back',
  refingerprint: 'The same finding was recorded twice',
  regressed: 'The problem came back',
  regression_detected_again: 'Found again after it was closed',
  released_by_user: 'A person separated the two findings',
  removed: 'Taken out of the task',
  held_for_a_check: 'Held for a check: every stored answer refused the request or was a block page',
  rules_changed: 'The rules of the scanner changed, so the scan does not show a fix',
  rules_unknown: 'It is not known which rules ran, so the scan does not show a fix',
  second_look_sample: 'Picked for a second look',
  secret_not_observed: 'The secret was not seen in this scan',
  seen_again: 'Seen again shortly after it was closed automatically',
  seen_behind_block_page: 'Seen only behind a block page or rate limit; not reopened',
  seen_in_older_commit: 'Seen in a scan of an older commit',
  sla_policy_changed: 'The deadline policy changed',
  source_mitigated: 'The source reports it as fixed',
  source_restored: 'The source is connected again',
  source_retired: 'The source was retired',
  source_stale: 'The source has sent nothing for a while',
  split: 'The task was split',
  superseded_by_newer_request: 'A newer request replaced it',
  suppression_relinked: 'Now covered by another suppression rule',
  taint_source_changed: 'The place the data comes from has changed',
  template_drift: 'The check itself has changed',
  ticket_status: 'The ticket changed',
  verified: 'The fix was verified',
  verified_by_filter: 'The fix was verified',
  version_changed: 'The installed version changed',
  vex_not_affected: 'The supplier says it is not affected',
  vex_statement: 'A supplier statement decides it',
  vex_statement_withdrawn: 'The VEX statement was withdrawn',
}

/** Two or more lower-case words joined by underscores: written by the server. */
const CODE = /^[a-z0-9]+(?:_[a-z0-9]+)+$/

export function activityReasonText(reason: string | undefined, t: ActivityT): string | undefined {
  const code = reason?.trim()
  if (!code) return undefined
  if (Object.hasOwn(ACTIVITY_REASONS, code)) {
    return t(`findings.activity.reason.${code}`, ACTIVITY_REASONS[code])
  }
  if ((ALL_CLOSURE_REASONS as string[]).includes(code)) return closureReasonLabel(t, code)
  return CODE.test(code) ? undefined : code
}
