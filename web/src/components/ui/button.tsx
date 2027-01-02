import * as React from 'react'
import { Slot } from '@radix-ui/react-slot'
import { cva, type VariantProps } from 'class-variance-authority'

import { cn } from '@/lib/utils'

// The icon-label gap is the button's own (gap-1.5): a margin on an icon
// (`me-2`) is ignored, so every icon sits the same distance from its label.
//
// Colours change without animation, except while the pointer or the keyboard
// is on the button (hover and focus fade in over --dur-fast). A variant that
// changes after load (data arriving, hydration) therefore never animates from
// one look to another: no light flash on first paint.
const buttonVariants = cva(
  "relative cursor-pointer inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-md text-body font-medium transition-none hover:transition-[color,background-color,border-color,box-shadow] focus-visible:transition-[color,background-color,border-color,box-shadow] duration-(--dur-fast) disabled:pointer-events-none disabled:opacity-50 [&_svg]:pointer-events-none [&>svg]:mx-0 [&_svg:not([class*='size-'])]:size-4 shrink-0 [&_svg]:shrink-0 outline-none max-md:text-dense max-md:before:absolute max-md:before:inset-x-0 max-md:before:top-1/2 max-md:before:h-touch-target max-md:before:-translate-y-1/2 focus-visible:border-ring focus-visible:ring-ring/50 focus-visible:ring-[3px] aria-invalid:ring-destructive/20 dark:aria-invalid:ring-destructive/40 aria-invalid:border-destructive",
  {
    variants: {
      // A button has a pale border on the card surface and no shadow; a field
      // has a clear border (3:1). Only floating layers cast a shadow.
      variant: {
        // The filled button: ink in light; in dark a toned paper (--primary-fill),
        // never a glaring white slab.
        default:
          'bg-primary-fill text-primary-foreground hover:bg-primary-fill-hover forced-colors:border',
        // The one primary call to action of an entry page (sign in, continue):
        // the teal fill. Entry pages only: app pages keep `default` (ink).
        signal: 'bg-signal text-signal-ink hover:bg-signal-hover forced-colors:border',
        destructive:
          'bg-destructive text-destructive-foreground hover:bg-destructive/90 focus-visible:ring-destructive/20 dark:focus-visible:ring-destructive/40 forced-colors:border',
        outline: 'border border-button-border bg-card hover:bg-accent hover:text-accent-foreground',
        // An irreversible action that is offered, not pushed: the outline box with a red label.
        'destructive-outline':
          'border border-destructive/50 bg-card text-destructive hover:bg-destructive/10 focus-visible:ring-destructive/20 dark:hover:bg-destructive/15',
        secondary:
          'bg-secondary text-secondary-foreground hover:bg-secondary/80 forced-colors:border',
        // An on/off button (`aria-pressed`): the outline box in both states,
        // filled while pressed. The border stays, so pressing it never
        // changes its width (outline and secondary differ by the border).
        toggle:
          'border border-button-border bg-card hover:bg-accent hover:text-accent-foreground aria-pressed:bg-secondary aria-pressed:text-secondary-foreground aria-pressed:hover:bg-secondary/80 dark:aria-pressed:bg-secondary dark:aria-pressed:hover:bg-secondary/80',
        ghost: 'hover:bg-accent hover:text-accent-foreground dark:hover:bg-accent/50',
        // A standalone link: plain at rest, underlined on hover and focus.
        link: 'text-signal-text underline-offset-4 hover:underline focus-visible:underline',
      },
      // Control scale ("Sizes" in web/docs/ui-style-contract.md): 32 default;
      // sm and icon-sm 28 in a dense place (density.tsx), 32 elsewhere; lg 36
      // (entry pages); xs 24 (the info icon). Below 768px the live UI's
      // heights (36; sm 32 in a dense place, 36 elsewhere; lg 40) with compact content (13px text, 10px
      // padding, 8 beside an icon) and an invisible touch target (::before):
      // 44px tall, the button's own width, so neighbours never share a hit
      // area and nothing reaches past the button's sides.
      size: {
        default:
          'h-control px-3 has-[>svg]:px-2.5 max-md:h-control-touch max-md:px-2.5 max-md:has-[>svg]:px-2',
        sm: 'h-control-dense px-2.5 has-[>svg]:px-2 max-md:h-control-touch-dense',
        // The same height for a label that names a thing: a long name wraps inside.
        'sm-wrap':
          'h-auto min-h-control-dense max-w-full shrink px-2.5 py-1 text-start break-words whitespace-normal max-md:min-h-control-touch-dense',
        // A text link set inside a line or under a card: the label's own height, no side padding.
        inline: 'h-auto px-0',
        lg: 'h-control-entry px-4 has-[>svg]:px-3 max-md:h-control-touch-lg max-md:px-2.5 max-md:has-[>svg]:px-2',
        icon: 'size-control max-md:size-control-touch',
        'icon-sm': 'size-control-dense max-md:size-control-touch-dense',
        xs: 'size-control-xs',
        // A segment inside a bordered 32 track (36 below 768): ViewSwitcher.
        'icon-seg': 'size-control-seg max-md:size-control-touch-seg',
        // The same segment with words in it.
        seg: 'h-control-seg px-2.5 max-md:h-control-touch-seg',
        // The one round button that floats over the page (CORNER_BUTTON): the
        // same 48 at every width, a full touch target by itself.
        'icon-corner': 'size-12 rounded-full',
      },
    },
    defaultVariants: {
      variant: 'default',
      size: 'default',
    },
  }
)

/**
 * A button whose label shows only from a width up (`hidden sm:inline`,
 * `sr-only sm:not-sr-only`) is icon-only below it, and a square there.
 * An always icon-only button takes an icon size (icon, icon-sm, xs).
 * src/components/ui/__tests__/icon-button-guard.test.ts enforces both.
 */
const ICON_ONLY_BELOW = {
  sm: 'max-sm:aspect-square max-sm:px-0 max-sm:has-[>svg]:px-0',
  md: 'max-md:aspect-square max-md:px-0 max-md:has-[>svg]:px-0',
  lg: 'max-lg:aspect-square max-lg:px-0 max-lg:has-[>svg]:px-0',
  // The list toolbar's container (DataTable): the label shows from @2xl.
  '@2xl/toolbar':
    '@max-2xl/toolbar:aspect-square @max-2xl/toolbar:px-0 @max-2xl/toolbar:has-[>svg]:px-0',
  // The list toolbar's view controls (Views, Group, Display): labels from a
  // 64rem toolbar (a 1366px screen with the sidebar), icons below it.
  // Also icon-only while the toolbar folds to fit one line (`data-fold`).
  '@5xl/toolbar':
    '@max-5xl/toolbar:aspect-square @max-5xl/toolbar:px-0 @max-5xl/toolbar:has-[>svg]:px-0 group-data-[fold=true]/toolbar:aspect-square group-data-[fold=true]/toolbar:px-0 group-data-[fold=true]/toolbar:has-[>svg]:px-0',
} as const

/**
 * The page header's actions below 640 px (PageHeader, `page-header-actions`):
 * a button with an icon shows only its first icon, as a square. The label is
 * still its text, so it stays the accessible name (font-size 0, not hidden),
 * and it returns from sm. One rule for every page instead of each page
 * choosing iconOnlyBelow; a text-only button keeps its label.
 */
const IN_PAGE_HEADER =
  'max-sm:in-data-[slot=page-header-actions]:has-[>svg]:aspect-square max-sm:in-data-[slot=page-header-actions]:has-[>svg]:gap-0 max-sm:in-data-[slot=page-header-actions]:has-[>svg]:px-0 max-sm:in-data-[slot=page-header-actions]:has-[>svg]:!text-[0px] max-sm:in-data-[slot=page-header-actions]:[&>svg~svg]:hidden max-sm:in-data-[slot=page-header-actions]:has-[>svg]:[&>span]:!text-[0px]' // anatomy-ok: hides the label visually on a phone, keeps it as the accessible name

function Button({
  className,
  variant,
  size,
  asChild = false,
  iconOnlyBelow,
  ...props
}: React.ComponentProps<'button'> &
  VariantProps<typeof buttonVariants> & {
    asChild?: boolean
    /** Icon-only below this breakpoint: drawn as a square there. */
    iconOnlyBelow?: keyof typeof ICON_ONLY_BELOW
  }) {
  const Comp = asChild ? Slot : 'button'

  return (
    <Comp
      data-slot="button"
      data-size={size ?? 'default'}
      data-variant={variant ?? 'default'}
      className={cn(
        buttonVariants({ variant, size }),
        IN_PAGE_HEADER,
        iconOnlyBelow && ICON_ONLY_BELOW[iconOnlyBelow],
        className
      )}
      {...props}
    />
  )
}

export { Button, buttonVariants }
