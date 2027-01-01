'use client'

import { EmptyCell } from '@/features/shared/components/empty-cell'
import { useMemo, useState } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import { toast } from 'sonner'
import { Main } from '@/components/layout'
import { Badge } from '@/components/ui/badge'
import { ShieldCheck } from 'lucide-react'
import {
  DataTable,
  DataTableRowActions,
  EmptyState,
  PageHeader,
  PageStack,
  RelativeTime,
} from '@/features/shared'
import { ListCount, ListToolbarTitle } from '@/features/shared/components/list-title-row'
import { toDisplayText } from '@/lib/untrusted-text'
import {
  confirmBreakGlassTest,
  resetAdminCredentials,
  unbindAdminIdP,
  updateAdminUser,
  useAdminPromotions,
  useAdminUsers,
} from '@console/features/admin-console/api/use-admin-users'
import { usePlatformRoleAssignments } from '@console/features/admin-console/api/use-platform-roles'
import { useAdmin } from '@console/features/admin-console/components/admin-console-shell'
import {
  AdminConfirmDialog,
  type AdminConfirmProof,
} from '@console/features/admin-console/components/admin-confirm-dialog'
import {
  ADMIN_ROLE_OPTIONS,
  CreateAdminDialog,
} from '@console/features/admin-console/components/create-admin-dialog'
import {
  type AdminRole,
  type AdminUserRecord,
  adminHas,
} from '@console/features/admin-console/types'
import { useTranslation } from '@/context/i18n-provider'
import { PendingPromotions } from '@console/features/admin-console/components/pending-promotions'
import { roleName, roleNames } from '@console/features/admin-console/lib/role-name'
import { RoleRequiredNotice } from '@console/features/admin-console/components/role-required-notice'

const roleLabel = (t: ReturnType<typeof useTranslation>['t'], r: AdminRole) => roleName(t, r)

type Pending =
  | { kind: 'reset'; admin: AdminUserRecord }
  | { kind: 'toggle'; admin: AdminUserRecord }
  | { kind: 'role'; admin: AdminUserRecord; role: AdminRole }
  | { kind: 'breakglass'; admin: AdminUserRecord }
  | { kind: 'test'; admin: AdminUserRecord }
  | { kind: 'unbind'; admin: AdminUserRecord }

/** Badges for how an administrator signs in. */
function SignInBadges({ a }: { a: AdminUserRecord }) {
  const { t } = useTranslation()

  return (
    <div className="flex flex-wrap gap-1 md:min-w-0 md:flex-nowrap md:overflow-hidden md:*:shrink-0">
      {a.is_break_glass && (
        <Badge variant="destructive">
          {t('admin.securityAdministratorsPage.breakGlass', 'Emergency access')}
        </Badge>
      )}
      {a.idp_bound && (
        <Badge variant="secondary">
          {t('admin.securityAdministratorsPage.identityProvider', 'Identity provider')}
        </Badge>
      )}
      {a.password_change_required && (
        <Badge variant="outline">
          {t('admin.securityAdministratorsPage.temporaryCredential', 'Temporary password')}
        </Badge>
      )}
      {!a.is_break_glass && !a.idp_bound && !a.password_change_required && (
        <span className="text-muted-foreground">
          {t('admin.securityAdministratorsPage.credential', 'Password')}
        </span>
      )}
    </div>
  )
}

/** Last confirmed test of a break-glass account, flagged after 90 days. */
function BreakGlassTested({ a }: { a: AdminUserRecord }) {
  const { t } = useTranslation()

  if (!a.is_break_glass)
    return (
      <EmptyCell
        title={t(
          'admin.securityAdministratorsPage.notBreakGlass',
          'Not an emergency-access account'
        )}
      />
    )
  return (
    <div className="flex flex-wrap items-center gap-1.5 md:flex-nowrap md:justify-end md:*:shrink-0">
      {a.break_glass_tested_at ? (
        <RelativeTime date={a.break_glass_tested_at} />
      ) : (
        <span className="text-muted-foreground">
          {t('admin.securityAdministratorsPage.never', 'Never')}
        </span>
      )}
      {a.break_glass_test_overdue && (
        <Badge variant="outline">
          {t('admin.securityAdministratorsPage.testOverdue', 'Test overdue')}
        </Badge>
      )}
    </div>
  )
}

export default function AdministratorsPage() {
  const { t } = useTranslation()
  const me = useAdmin()
  const isSuper = adminHas(me, 'platform.admins.read')
  const { data, error, isLoading, mutate } = useAdminUsers(1, isSuper)
  // The same SWR key as the list of waiting promotions: a new one shows at once.
  const { mutate: mutatePromotions } = useAdminPromotions(isSuper)
  // Every role a person holds. Until it is read, the base role stands alone.
  const { data: assignments, mutate: mutateRoles } = usePlatformRoleAssignments(isSuper)
  const rolesOf = useMemo(
    () => new Map((assignments?.data ?? []).map((a) => [a.admin_id, a.roles])),
    [assignments]
  )
  const [pending, setPending] = useState<Pending | null>(null)
  const admins = useMemo(() => data?.data ?? [], [data])

  // Every roster change is a step-up route: the dialog asks the reason and a
  // fresh code, sends them with the request and stays open on a refusal
  // (AdminConfirmDialog shows it), so nothing here catches.
  const confirm = async (proof: AdminConfirmProof) => {
    if (!pending) return
    if (pending.kind === 'reset') {
      await resetAdminCredentials(pending.admin.id, proof)
      toast.success(
        t(
          'admin.securityAdministratorsPage.willSetUpTwoStep',
          '{email} will set up two-step verification again when they next open the console',
          { email: pending.admin.email }
        )
      )
    } else if (pending.kind === 'toggle') {
      await updateAdminUser(pending.admin.id, { is_active: !pending.admin.is_active }, proof)
      toast.success(
        pending.admin.is_active
          ? t(
              'admin.securityAdministratorsPage.administratorDeactivated',
              'Administrator deactivated'
            )
          : t(
              'admin.securityAdministratorsPage.administratorReactivated',
              'Administrator reactivated'
            )
      )
    } else if (pending.kind === 'role') {
      await updateAdminUser(pending.admin.id, { role: pending.role }, proof)
      toast.success(
        t('admin.securityAdministratorsPage.isNowRole', '{email} is now {role}', {
          email: pending.admin.email,
          role: roleLabel(t, pending.role),
        })
      )
    } else if (pending.kind === 'breakglass') {
      await updateAdminUser(
        pending.admin.id,
        { is_break_glass: !pending.admin.is_break_glass },
        proof
      )
      toast.success(
        pending.admin.is_break_glass
          ? t(
              'admin.securityAdministratorsPage.isNoLongerABreak',
              '{email} is no longer an emergency access account',
              { email: pending.admin.email }
            )
          : t(
              'admin.securityAdministratorsPage.isNowABreakGlass',
              '{email} is now an emergency access account',
              { email: pending.admin.email }
            )
      )
    } else if (pending.kind === 'test') {
      await confirmBreakGlassTest(pending.admin.id, proof)
      toast.success(
        t('admin.securityAdministratorsPage.testOfRecorded', 'Test of {email} recorded', {
          email: pending.admin.email,
        })
      )
    } else {
      await unbindAdminIdP(pending.admin.id, proof)
      toast.success(
        t(
          'admin.securityAdministratorsPage.isBoundAgainOnTheir',
          '{email} is bound again on their next IdP sign-in',
          { email: pending.admin.email }
        )
      )
    }
    void mutate()
    void mutateRoles()
  }

  const columns = useMemo<ColumnDef<AdminUserRecord>[]>(
    () => [
      {
        accessorKey: 'name',
        header: t('admin.securityAdministratorsPage.administrator', 'Administrator'),
        // The administrator is the row's name (name, then the address): it
        // stays in view while the table scrolls sideways. There is no
        // administrator page, so it is not a link.
        meta: {
          kind: 'name',
          pin: 'start',
          label: t('admin.securityAdministratorsPage.administrator', 'Administrator'),
        },
        // The table search matches the name and the address.
        filterFn: (row, _id, value: string) =>
          `${row.original.name} ${row.original.email}`
            .toLowerCase()
            .includes(String(value).toLowerCase()),
        cell: ({ row }) => {
          const a = row.original
          const name = toDisplayText(a.name || a.email)
          return (
            <div className="flex min-w-0 items-baseline gap-2">
              {/* The name keeps its room (up to 60 % of the cell); the address
                  is the one that gives way. */}
              <span className="max-w-[60%] shrink-0 truncate font-medium" title={name}>
                {name}
              </span>
              {a.name && a.name !== a.email && (
                <span
                  className="min-w-0 truncate text-muted-foreground"
                  title={toDisplayText(a.email)}
                >
                  {toDisplayText(a.email)}
                </span>
              )}
            </div>
          )
        },
      },
      {
        accessorKey: 'role',
        header: t('admin.securityAdministratorsPage.role', 'Role'),
        meta: {
          kind: 'text',
          label: t('admin.securityAdministratorsPage.role', 'Role'),
        },
        cell: ({ row }) => {
          const names = roleNames(t, row.original.role, rolesOf.get(row.original.id))
          return (
            <span className="block truncate" title={names}>
              {names}
            </span>
          )
        },
      },
      {
        id: 'sign_in',
        header: t('admin.securityAdministratorsPage.signIn', 'Sign-in'),
        enableSorting: false,
        meta: {
          kind: 'tags',
          dropOrder: 2,
          label: t('admin.securityAdministratorsPage.signIn', 'Sign-in'),
        },
        cell: ({ row }) => <SignInBadges a={row.original} />,
      },
      {
        id: 'break_glass_tested',
        header: t('admin.securityAdministratorsPage.lastTested', 'Last tested'),
        enableSorting: false,
        meta: {
          kind: 'datetime-recent',
          dropOrder: 1,
          label: t('admin.securityAdministratorsPage.lastTested', 'Last tested'),
        },
        cell: ({ row }) => <BreakGlassTested a={row.original} />,
      },
      {
        accessorKey: 'is_active',
        header: t('admin.securityAdministratorsPage.status', 'Status'),
        meta: {
          kind: 'status',
          label: t('admin.securityAdministratorsPage.status', 'Status'),
        },
        cell: ({ row }) =>
          row.original.is_active ? (
            <Badge variant="secondary">
              {t('admin.securityAdministratorsPage.active', 'Active')}
            </Badge>
          ) : (
            <Badge variant="outline">
              {t('admin.securityAdministratorsPage.deactivated', 'Deactivated')}
            </Badge>
          ),
      },
      {
        accessorKey: 'last_used_at',
        header: t('admin.securityAdministratorsPage.lastActive', 'Last active'),
        meta: {
          kind: 'datetime-recent',
          label: t('admin.securityAdministratorsPage.lastActive', 'Last active'),
        },
        cell: ({ row }) =>
          row.original.last_used_at ? (
            <RelativeTime date={row.original.last_used_at} />
          ) : (
            <span className="text-muted-foreground">
              {t('admin.securityAdministratorsPage.never', 'Never')}
            </span>
          ),
      },
      {
        id: 'actions',
        header: '',
        enableSorting: false,
        meta: { kind: 'actions' },
        cell: ({ row }) => {
          const a = row.original
          if (a.id === me.id) return null // not on your own account
          return (
            <DataTableRowActions
              label={t(
                'admin.securityAdministratorsPage.rowActions',
                'Actions for the administrator {email}',
                { email: toDisplayText(a.email) }
              )}
              actions={[
                ...ADMIN_ROLE_OPTIONS.filter((o) => o.value !== a.role).map((o) => ({
                  label: t('admin.securityAdministratorsPage.makeRole', 'Make {role}', {
                    role: roleName(t, o.value).toLowerCase(),
                  }),
                  onClick: () => setPending({ kind: 'role', admin: a, role: o.value }),
                })),
                ...(a.is_break_glass && a.last_used_at
                  ? [
                      {
                        label: t(
                          'admin.securityAdministratorsPage.confirmLastSignInWas',
                          'Confirm last sign-in was a test'
                        ),
                        onClick: () => setPending({ kind: 'test', admin: a }),
                        separatorBefore: true,
                      },
                    ]
                  : []),
                ...(a.role === 'super_admin' && !a.idp_bound
                  ? [
                      {
                        label: a.is_break_glass
                          ? t(
                              'admin.securityAdministratorsPage.unmarkBreakGlass',
                              'Unmark emergency access'
                            )
                          : t(
                              'admin.securityAdministratorsPage.markAsBreakGlass',
                              'Mark as emergency access'
                            ),
                        onClick: () => setPending({ kind: 'breakglass', admin: a }),
                      },
                    ]
                  : []),
                ...(a.idp_bound
                  ? [
                      {
                        label: t(
                          'admin.securityAdministratorsPage.removeIdentityProviderBinding',
                          'Remove identity provider binding'
                        ),
                        onClick: () => setPending({ kind: 'unbind', admin: a }),
                        destructive: true,
                      },
                    ]
                  : []),
                {
                  label: t(
                    'admin.securityAdministratorsPage.resetTwoStepVerification',
                    'Reset two-step verification'
                  ),
                  onClick: () => setPending({ kind: 'reset', admin: a }),
                  separatorBefore: true,
                  destructive: true,
                },
                {
                  label: a.is_active
                    ? t('admin.securityAdministratorsPage.deactivate', 'Deactivate')
                    : t('admin.securityAdministratorsPage.reactivate', 'Reactivate'),
                  onClick: () => setPending({ kind: 'toggle', admin: a }),
                  destructive: a.is_active,
                },
              ]}
            />
          )
        },
      },
    ],
    [me.id, rolesOf, t]
  )

  if (!isSuper) {
    return (
      <Main>
        <PageStack>
          <PageHeader title={t('admin.nav.administrators', 'Administrators')} />
          <RoleRequiredNotice needed="super_admin" variant="page" />
        </PageStack>
      </Main>
    )
  }

  // Title, consequence and a confirm button that repeats the verb, per action.
  const copy = (() => {
    if (!pending) return { title: '', desc: '', confirm: '', reason: '' }
    const email = pending.admin.email
    switch (pending.kind) {
      case 'reset':
        return {
          title: t('confirm.admin.resetTitle', 'Reset two-step verification for {email}?', {
            email,
          }),
          desc: t(
            'confirm.admin.resetDesc',
            "They are signed out of the console and must set up two-step verification again the next time they open it. Use this when they lose their authenticator. Their password is their account's and is reset from the sign-in page."
          ),
          confirm: t('confirm.admin.reset', 'Reset'),
          reason: t(
            'admin.securityAdministratorsPage.reasonReset',
            'Lost their authenticator, request 2231 confirmed by phone'
          ),
        }
      case 'toggle':
        return pending.admin.is_active
          ? {
              title: t('confirm.admin.deactivateTitle', 'Deactivate the administrator {email}?', {
                email,
              }),
              desc: t('confirm.admin.deactivateDesc', 'They can no longer open the console.'),
              confirm: t('confirm.admin.deactivate', 'Deactivate'),
              reason: t(
                'admin.securityAdministratorsPage.reasonDeactivate',
                'Left the operations team, ticket 2231'
              ),
            }
          : {
              title: t('confirm.admin.reactivateTitle', 'Reactivate the administrator {email}?', {
                email,
              }),
              desc: t('confirm.admin.reactivateDesc', 'They can sign in again.'),
              confirm: t('confirm.admin.reactivate', 'Reactivate'),
              reason: t(
                'admin.securityAdministratorsPage.reasonReactivate',
                'Back from leave, approved in ticket 2231'
              ),
            }
      case 'role':
        return {
          title: t('confirm.admin.roleTitle', 'Change the role of {email}?', { email }),
          desc: t('confirm.admin.roleDesc', 'They become {role}.', {
            role: roleLabel(t, pending.role),
          }),
          confirm: t('confirm.admin.role', 'Change role'),
          reason: t(
            'admin.securityAdministratorsPage.reasonRole',
            'Takes over on-call duty, change 2231'
          ),
        }
      case 'breakglass':
        return pending.admin.is_break_glass
          ? {
              title: t('confirm.admin.unmarkTitle', 'Unmark {email} as emergency access?', {
                email,
              }),
              desc: t(
                'confirm.admin.unmarkDesc',
                'It becomes a normal administrator: it can be bound to the identity provider and is subject to "require IdP".'
              ),
              confirm: t('confirm.admin.unmark', 'Unmark'),
              reason: t(
                'admin.securityAdministratorsPage.reasonUnmark',
                'Replaced by the new emergency account, change 2231'
              ),
            }
          : {
              title: t('confirm.admin.markTitle', 'Mark {email} as emergency access?', { email }),
              desc: t(
                'confirm.admin.markDesc',
                'It becomes a local emergency-access account: never bound to the identity provider, allowed to use its password when the IdP is required, and every sign-in alerts all administrators.'
              ),
              confirm: t('confirm.admin.mark', 'Mark as emergency access'),
              reason: t(
                'admin.securityAdministratorsPage.reasonMark',
                'Kept in the safe as the emergency account, change 2231'
              ),
            }
      case 'test':
        return {
          title: t('confirm.admin.testTitle', 'Record the emergency access test for {email}?', {
            email,
          }),
          desc: t(
            'confirm.admin.testDesc',
            'Records its last sign-in as its periodic test. Confirm only if that sign-in was a planned test, not an emergency or an unexpected use.'
          ),
          confirm: t('confirm.admin.test', 'Record test'),
          reason: t(
            'admin.securityAdministratorsPage.reasonTest',
            'Quarterly emergency access drill, change 2231'
          ),
        }
      case 'unbind':
        return {
          title: t(
            'confirm.admin.unbindTitle',
            'Remove the identity provider binding of {email}?',
            {
              email,
            }
          ),
          desc: t(
            'confirm.admin.unbindDesc',
            'They are signed out of the console. Their next identity-provider sign-in binds them again by verified email.'
          ),
          confirm: t('confirm.remove', 'Remove'),
          reason: t(
            'admin.securityAdministratorsPage.reasonUnbind',
            'Signed in with the wrong directory account, ticket 2231'
          ),
        }
      default:
        return { title: '', desc: '', confirm: '', reason: '' }
    }
  })()

  return (
    <Main>
      <PageStack>
        <PageHeader
          title={t('admin.securityAdministratorsPage.administrators', 'Administrators')}
          description={t(
            'admin.securityAdministratorsPage.peopleWhoAdministerThisInstallation',
            'People who administer this installation. Separate from organization accounts.'
          )}
        >
          <CreateAdminDialog
            onCreated={() => {
              void mutate()
              void mutatePromotions()
              void mutateRoles()
            }}
          />
        </PageHeader>
        <DataTable
          // The list's name and count start the toolbar row (no row of their own).
          toolbarTitle={
            <ListToolbarTitle
              title={t('admin.securityAdministratorsPage.viewAll', 'All administrators')}
              count={
                <ListCount
                  total={admins.length}
                  loading={!data && !error}
                  failed={!!error && 'said-below'}
                  label={t(
                    'admin.securityAdministratorsPage.total',
                    '{count, plural, one {# administrator} other {# administrators}}',
                    { count: admins.length }
                  )}
                />
              }
            />
          }
          // When the table scrolls sideways the row menu stays in view.
          pinActions
          columns={columns}
          data={admins}
          caption={t('admin.securityAdministratorsPage.administrators', 'Administrators')}
          getRowId={(a) => a.id}
          error={error}
          onRetry={() => void mutate()}
          errorTitle={t('admin.securityAdministratorsPage.administrators2', 'administrators')}
          isLoading={isLoading && !data}
          searchKey="name"
          searchPlaceholder={t(
            'admin.securityAdministratorsPage.searchPlaceholder',
            'Search administrators…'
          )}
          showSelectionCount={false}
          mobileCards
          paginationNoun={t('admin.securityAdministratorsPage.noun', 'administrators')}
          emptyState={{
            nothingYet: (
              <EmptyState
                icon={ShieldCheck}
                title={t('admin.securityAdministratorsPage.empty', 'No administrators yet')}
              />
            ),
            noMatch: {
              title: t(
                'admin.securityAdministratorsPage.noMatch',
                'No administrator matches this search'
              ),
            },
          }}
        />
        <PendingPromotions enabled={isSuper} />
        <AdminConfirmDialog
          open={pending !== null}
          onOpenChange={(open) => !open && setPending(null)}
          title={copy.title}
          description={copy.desc}
          confirmLabel={copy.confirm}
          reasonPlaceholder={copy.reason}
          destructive={
            pending?.kind === 'reset' ||
            pending?.kind === 'unbind' ||
            (pending?.kind === 'toggle' && pending.admin.is_active)
          }
          rideWindow
          fillReason
          requireCode
          onConfirm={confirm}
        />
      </PageStack>
    </Main>
  )
}
