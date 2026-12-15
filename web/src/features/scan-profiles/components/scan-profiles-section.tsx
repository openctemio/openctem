'use client'

import * as React from 'react'
import { useState, useMemo, useCallback } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import { Plus, Settings2, Star, Copy, Pencil, Trash2, Sparkles, ChevronDown } from 'lucide-react'
import { toast } from 'sonner'
import { getErrorMessage } from '@/lib/api/error-handler'

import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { RefreshButton, TableSkeleton } from '@/components/list-page-parts'

import {
  DataTable,
  DataTableColumnHeader,
  DataTableRowActions,
  EmptyState,
  ErrorState,
  PageHeader,
  type RowAction,
  PageStack,
} from '@/features/shared'
import { PersonPhoneCard } from '@/features/organization/components/person-phone-card'
import { AddScanProfileDialog } from './add-scan-profile-dialog'
import { EditScanProfileDialog } from './edit-scan-profile-dialog'
import { CloneScanProfileDialog } from './clone-scan-profile-dialog'
import { AddPresetDialog } from './add-preset-dialog'
import { Can, Permission, useCanMutate } from '@/lib/permissions'
import {
  useScanProfiles,
  useDeleteScanProfile,
  useSetDefaultScanProfile,
  invalidateScanProfilesCache,
} from '@/lib/api/scan-profile-hooks'
import type { ScanProfile } from '@/lib/api/scan-profile-types'
import { gateSummary } from '../gate-summary'
import { CellNameLine } from '@/features/shared/components/cell-name-line'
import { useTranslation } from '@/context/i18n-provider'

export function ScanProfilesSection() {
  const { t } = useTranslation()
  // Dialog states
  const [addDialogOpen, setAddDialogOpen] = useState(false)
  const [presetDialogOpen, setPresetDialogOpen] = useState(false)
  const [editDialogOpen, setEditDialogOpen] = useState(false)
  const [cloneDialogOpen, setCloneDialogOpen] = useState(false)
  const [deleteDialogOpen, setDeleteDialogOpen] = useState(false)

  // Selected profile for dialogs
  const [selectedProfile, setSelectedProfile] = useState<ScanProfile | null>(null)

  // API data
  const { data: profilesData, error, isLoading, mutate } = useScanProfiles()
  const profiles: ScanProfile[] = React.useMemo(
    () => profilesData?.items ?? [],
    [profilesData?.items]
  )

  // Delete mutation
  const { trigger: deleteProfile, isMutating: isDeleting } = useDeleteScanProfile(
    selectedProfile?.id || ''
  )

  // Set default mutation
  const { trigger: setDefaultProfile, isMutating: isSettingDefault } = useSetDefaultScanProfile()
  // The default profile is organization-wide: owner/admin only (the API gate).
  const canSetDefault = useCanMutate('POST /api/v1/scan-profiles/{id}/set-default')

  // Handlers
  // After a create, edit or delete the dialog has already said what
  // happened: read the list again without a second toast.
  const reload = useCallback(async () => {
    await invalidateScanProfilesCache()
    await mutate()
  }, [mutate])

  // The Refresh button: the only act whose result is "refreshed".
  const handleRefresh = useCallback(async () => {
    await reload()
    toast.success(t('scans.profiles.refreshed'))
  }, [reload, t])

  const handleEditProfile = useCallback((profile: ScanProfile) => {
    setSelectedProfile(profile)
    setEditDialogOpen(true)
  }, [])

  const handleCloneProfile = useCallback((profile: ScanProfile) => {
    setSelectedProfile(profile)
    setCloneDialogOpen(true)
  }, [])

  const handleDeleteClick = useCallback((profile: ScanProfile) => {
    setSelectedProfile(profile)
    setDeleteDialogOpen(true)
  }, [])

  const handleDeleteConfirm = useCallback(async () => {
    if (!selectedProfile) return
    try {
      await deleteProfile()
      toast.success(t('scans.profiles.deleted', undefined, { name: selectedProfile.name }))
      await invalidateScanProfilesCache()
      setDeleteDialogOpen(false)
      setSelectedProfile(null)
    } catch (err) {
      toast.error(getErrorMessage(err, t('scans.profiles.deleteFailed')))
    }
  }, [selectedProfile, deleteProfile, t])

  const handleSetDefault = useCallback(
    async (profile: ScanProfile) => {
      try {
        await setDefaultProfile(profile.id)
        toast.success(t('scans.profiles.defaultSet', undefined, { name: profile.name }))
        await invalidateScanProfilesCache()
      } catch (err) {
        toast.error(getErrorMessage(err, t('scans.profiles.defaultFailed')))
      }
    },
    [setDefaultProfile, t]
  )

  // A profile's marks (default, system, rule sources), in its row and its phone card.
  const badgesFor = useCallback(
    (profile: ScanProfile) => (
      <>
        {profile.is_default && (
          <Badge variant="secondary" className="gap-1">
            <Star className="h-3 w-3 fill-current" />
            {t('scans.profiles.badge.default')}
          </Badge>
        )}
        {profile.is_system && <Badge variant="outline">{t('scans.profiles.badge.system')}</Badge>}
        {profile.rule_sources && profile.rule_sources !== 'both' && (
          <Badge variant="outline">{t(`scans.profiles.rules.${profile.rule_sources}`)}</Badge>
        )}
      </>
    ),
    [t]
  )

  const actionsFor = useCallback(
    (profile: ScanProfile) => (
      <Can permission={[Permission.ScanProfilesWrite, Permission.ScanProfilesDelete]}>
        <DataTableRowActions
          title={profile.name}
          label={t('common.rowActions.actionsFor', 'Actions for {name}', {
            name: profile.name,
          })}
          actions={[
            ...(!profile.is_default && canSetDefault
              ? ([
                  {
                    label: t('scans.profiles.setAsDefault'),
                    icon: Star,
                    onClick: () => handleSetDefault(profile),
                    disabled: isSettingDefault,
                    permission: Permission.ScanProfilesWrite,
                  },
                ] satisfies RowAction[])
              : []),
            // The default profile is organization-wide: owner or admin edits it.
            ...(!profile.is_default || canSetDefault
              ? ([
                  {
                    label: t('scans.profiles.edit'),
                    icon: Pencil,
                    onClick: () => handleEditProfile(profile),
                    permission: Permission.ScanProfilesWrite,
                  },
                ] satisfies RowAction[])
              : []),
            {
              label: t('scans.profiles.clone'),
              icon: Copy,
              onClick: () => handleCloneProfile(profile),
              permission: Permission.ScanProfilesWrite,
            },
            ...(!profile.is_system
              ? ([
                  {
                    label: t('scans.profiles.delete'),
                    icon: Trash2,
                    onClick: () => handleDeleteClick(profile),
                    destructive: true,
                    separatorBefore: true,
                    permission: Permission.ScanProfilesDelete,
                  },
                ] satisfies RowAction[])
              : []),
          ]}
        />
      </Can>
    ),
    [
      handleSetDefault,
      handleEditProfile,
      handleCloneProfile,
      handleDeleteClick,
      isSettingDefault,
      canSetDefault,
      t,
    ]
  )

  const columns = useMemo<ColumnDef<ScanProfile>[]>(
    () => [
      {
        id: 'name',
        // The row's name: its description may end in an ellipsis, the full
        // text in the cell's title.
        meta: { kind: 'name', label: t('scans.profiles.name') },
        accessorFn: (p) => `${p.name} ${p.description ?? ''}`,
        header: ({ column }) => (
          <DataTableColumnHeader column={column} title={t('scans.profiles.name')} />
        ),
        cell: ({ row }) => {
          const profile = row.original
          // One line (D6): the name, its marks, then the description as a
          // muted note that gives way first.
          return (
            <CellNameLine
              name={
                <span className="block truncate font-medium" title={profile.name} dir="auto">
                  {profile.name}
                </span>
              }
              marks={badgesFor(profile)}
              note={profile.description}
              noteDir="auto"
            />
          )
        },
      },
      {
        id: 'rule',
        accessorFn: (p) => gateSummary(p.quality_gate, t),
        header: ({ column }) => (
          <DataTableColumnHeader column={column} title={t('scans.profiles.col.rule')} />
        ),
        cell: ({ getValue }) => (
          <span className="text-sm text-muted-foreground">{getValue<string>()}</span>
        ),
      },
      {
        id: 'actions',
        enableSorting: false,
        enableHiding: false,
        cell: ({ row }) => actionsFor(row.original),
      },
    ],
    [badgesFor, actionsFor, t]
  )

  const addMenu = (
    <Can permission={Permission.ScanProfilesWrite}>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button size="sm">
            <Plus className="h-4 w-4" />
            {t('scans.profiles.add')}
            <ChevronDown className="h-4 w-4" />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent>
          <DropdownMenuItem onClick={() => setAddDialogOpen(true)}>
            <Plus className="me-2 h-4 w-4" />
            {t('scans.profiles.addCustom')}
          </DropdownMenuItem>
          <DropdownMenuItem onClick={() => setPresetDialogOpen(true)}>
            <Sparkles className="me-2 h-4 w-4" />
            {t('scans.profiles.addPreset')}
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
    </Can>
  )

  let body: React.ReactNode
  if (error) {
    body = (
      <ErrorState title={t('scans.profiles.errorTitle')} error={error} onRetry={handleRefresh} />
    )
  } else if (isLoading) {
    body = <TableSkeleton rows={4} />
  } else if (profiles.length === 0) {
    body = (
      <EmptyState
        icon={Settings2}
        title={t('scans.profiles.empty')}
        description={t('scans.profiles.emptyDesc')}
      />
    )
  } else {
    body = (
      <DataTable
        columns={columns}
        data={profiles}
        getRowId={(p) => p.id}
        searchPlaceholder={t('scans.profiles.search')}
        toolbarEnd={<RefreshButton onClick={handleRefresh} loading={isLoading} />}
        // A phone card: the name wraps, the marks and the rule read whole.
        mobileRow={(profile) => (
          <PersonPhoneCard
            title={profile.name}
            address={profile.description || undefined}
            facts={
              <>
                {badgesFor(profile)}
                <span className="text-cap text-muted-foreground">
                  {gateSummary(profile.quality_gate, t)}
                </span>
              </>
            }
            menu={actionsFor(profile)}
          />
        )}
        emptyMessage={t('scans.profiles.noMatch')}
      />
    )
  }

  return (
    <PageStack>
      <PageHeader title={t('scans.profiles.title')} description={t('scans.profiles.pageDesc')}>
        {addMenu}
      </PageHeader>

      {body}

      {/* Dialogs */}
      <AddScanProfileDialog
        open={addDialogOpen}
        onOpenChange={setAddDialogOpen}
        onSuccess={reload}
      />

      <AddPresetDialog open={presetDialogOpen} onOpenChange={setPresetDialogOpen} />

      {selectedProfile && (
        <>
          <EditScanProfileDialog
            open={editDialogOpen}
            onOpenChange={setEditDialogOpen}
            profile={selectedProfile}
            onSuccess={reload}
          />

          <CloneScanProfileDialog
            open={cloneDialogOpen}
            onOpenChange={setCloneDialogOpen}
            profile={selectedProfile}
            onSuccess={reload}
          />
        </>
      )}

      {/* Delete Confirmation */}
      <ConfirmDialog
        open={deleteDialogOpen}
        onOpenChange={setDeleteDialogOpen}
        title={t('confirm.scanProfile.deleteTitle', 'Delete the scan profile {name}?', {
          name: selectedProfile?.name ?? '',
        })}
        desc={t(
          'confirm.scanProfile.deleteDesc',
          'It can no longer be chosen for scans. This cannot be undone.'
        )}
        confirmText={t('confirm.delete', 'Delete')}
        destructive
        isLoading={isDeleting}
        handleConfirm={handleDeleteConfirm}
      />
    </PageStack>
  )
}
