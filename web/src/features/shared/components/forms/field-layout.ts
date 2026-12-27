/**
 * One labelled field (`SettingsField`, `FormField`): the label above the
 * control, the notes under it, the control as wide as its column. The caller
 * makes the field a `@container/field`.
 *
 * A field alone on a very wide row (60rem and more, a 1920 px screen) is not
 * drawn 80rem long: its label and notes take the first half of the row and
 * the control the second, the half a field grid gives it, so the control
 * still ends where every other field ends.
 */
export const FIELD_LAYOUT =
  'flex min-w-0 flex-col gap-1.5 @[60rem]/field:grid @[60rem]/field:grid-cols-2 @[60rem]/field:grid-rows-[auto_auto_1fr] @[60rem]/field:items-start @[60rem]/field:gap-x-4 @[60rem]/field:gap-y-0.5'

/** The box of the control: not there below 60rem, the second half from there. */
export const FIELD_CONTROL =
  'contents @[60rem]/field:col-start-2 @[60rem]/field:row-span-3 @[60rem]/field:row-start-1 @[60rem]/field:flex @[60rem]/field:min-w-0 @[60rem]/field:flex-col @[60rem]/field:gap-1.5'
