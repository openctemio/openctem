import { ATTRIBUTION_FILTER_VALUES, type InventoryFilters } from '../../lib/inventory-url'

/** The asset reasons of Needs attention. */
export type AttentionReason =
  | 'validate_primary'
  | 'decide_monitoring'
  | 'no_owner'
  | 'context'
  | 'unscanned'
  | 'missing_details'
  | 'missing_link'
  | 'owner_not_confirmed'

/**
 * The monitoring states that wait for a person: a name awaiting review, or a
 * discovered one with too little evidence. Every attribution state is asked,
 * since the inventory's default leaves names awaiting review out.
 */
const UNDECIDED: InventoryFilters = {
  monitoringState: ['pending_decision', 'unvalidated'],
  attribution: [...ATTRIBUTION_FILTER_VALUES],
}

/** Each reason as an inventory filter: the list here and the inventory link agree. */
export const ATTENTION_FILTERS: Record<AttentionReason, InventoryFilters> = {
  validate_primary: { ...UNDECIDED, isPrimary: true },
  decide_monitoring: UNDECIDED,
  no_owner: { hasOwner: false },
  context: { criticalities: ['none'] },
  unscanned: { coverage: 'uncovered' },
  missing_details: { health: 'missing_details' },
  missing_link: { health: 'missing_link' },
  owner_not_confirmed: { ownerConfirmation: 'open' },
}
