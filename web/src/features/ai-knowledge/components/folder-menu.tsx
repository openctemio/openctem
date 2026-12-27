'use client'

import { useState } from 'react'
import { Ellipsis } from 'lucide-react'
import { toast } from 'sonner'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { ActionMenu, type ActionMenuEntry } from '@/components/ui/action-menu'
import { IconButton } from '@/components/ui/icon-button'
import { useTranslation } from '@/context/i18n-provider'
import { getErrorMessage } from '@/lib/api/error-handler'
import { toDisplayText } from '@/lib/untrusted-text'

import { knowledge, useKnowledgeRefresh, type KnowledgeSource } from '../api/use-ai-knowledge'
import { RenameDialog } from './folder-dialog'

/** What can be done with a folder as a whole. */
export function FolderMenu({
  folder,
  onNewFile,
}: {
  folder: KnowledgeSource
  onNewFile: () => void
}) {
  const { t } = useTranslation()
  const refresh = useKnowledgeRefresh()
  const [ask, setAsk] = useState<'rename' | 'off' | 'on' | 'delete' | null>(null)
  const name = toDisplayText(folder.name)
  const off = folder.status === 'disabled'

  const run = async (action: () => Promise<unknown>, done: string) => {
    try {
      await action()
      toast.success(done)
      setAsk(null)
      await refresh()
    } catch (err) {
      toast.error(getErrorMessage(err))
    }
  }

  const items: ActionMenuEntry[] = [
    ...(folder.status === 'pending' || folder.status === 'approved'
      ? [
          {
            id: 'new',
            label: t('settings.ai.knowledge.newFile', 'New file'),
            onSelect: onNewFile,
          },
        ]
      : []),
    {
      id: 'rename',
      label: t('settings.ai.knowledge.rename', 'Rename'),
      onSelect: () => setAsk('rename'),
    },
    ...(off
      ? [
          {
            id: 'on',
            label: t('settings.ai.knowledge.folder.on', 'Turn on'),
            onSelect: () => setAsk('on'),
          },
        ]
      : []),
    ...(folder.status === 'approved'
      ? [
          {
            id: 'off',
            label: t('settings.ai.knowledge.folder.off', 'Turn off'),
            onSelect: () => setAsk('off'),
          },
        ]
      : []),
    {
      id: 'delete',
      label: t('settings.ai.knowledge.folder.delete', 'Delete folder'),
      destructive: true,
      onSelect: () => setAsk('delete'),
    },
  ]

  return (
    <>
      <ActionMenu
        keepMenu
        items={items}
        title={name}
        label={t('settings.ai.knowledge.folder.menu', 'Actions for {name}', { name })}
        trigger={
          <IconButton
            variant="ghost"
            size="icon-sm"
            tooltip={false}
            label={t('settings.ai.knowledge.folder.menu', 'Actions for {name}', { name })}
          >
            <Ellipsis aria-hidden />
          </IconButton>
        }
      />
      {ask === 'rename' && (
        <RenameDialog
          title={t('settings.ai.knowledge.folder.rename', 'Rename folder')}
          value={folder.name}
          maxLength={120}
          onSubmit={async (next) => {
            await knowledge.renameSource(folder.id, next, folder.description)
            await refresh()
          }}
          onClose={() => setAsk(null)}
        />
      )}
      <ConfirmDialog
        open={ask === 'on'}
        onOpenChange={(o) => !o && setAsk(null)}
        title={t('settings.ai.knowledge.folder.onTitle', 'Turn on this folder?')}
        desc={name}
        consequences={[
          t('settings.ai.knowledge.folder.onApproved', 'AI reads its approved texts again'),
          t('settings.ai.knowledge.folder.onWaiting', 'Waiting texts still wait for approval'),
        ]}
        confirmText={t('settings.ai.knowledge.folder.on', 'Turn on')}
        audited
        handleConfirm={() =>
          run(
            () => knowledge.approveSource(folder.id),
            t('settings.ai.knowledge.folder.onDone', 'Folder is on')
          )
        }
      />
      <ConfirmDialog
        open={ask === 'off'}
        onOpenChange={(o) => !o && setAsk(null)}
        title={t('settings.ai.knowledge.folder.offTitle', 'Turn off this folder?')}
        desc={name}
        consequences={[
          t('settings.ai.knowledge.folder.offStops', 'AI stops reading every file in it'),
          t('settings.ai.knowledge.folder.offKeeps', 'Files and drafts stay'),
        ]}
        confirmText={t('settings.ai.knowledge.folder.off', 'Turn off')}
        audited
        handleConfirm={() =>
          run(
            () => knowledge.turnOffSource(folder.id),
            t('settings.ai.knowledge.folder.offDone', 'Folder is off')
          )
        }
      />
      <ConfirmDialog
        open={ask === 'delete'}
        onOpenChange={(o) => !o && setAsk(null)}
        destructive
        title={t('settings.ai.knowledge.folder.deleteTitle', 'Delete this folder?')}
        desc={name}
        consequences={[
          t(
            'settings.ai.knowledge.folder.deleteFiles',
            '{count, plural, =0 {It has no sent files} one {# file with all versions goes} other {# files with all versions go}}',
            { count: folder.documents }
          ),
          t('settings.ai.knowledge.folder.deleteDrafts', 'Drafts in it go too'),
          t('settings.ai.knowledge.folder.deleteStops', 'AI stops reading it at once'),
        ]}
        confirmText={t('settings.ai.knowledge.folder.delete', 'Delete folder')}
        audited
        handleConfirm={() =>
          run(
            () => knowledge.deleteSource(folder.id),
            t('settings.ai.knowledge.folder.deleteDone', 'Folder deleted')
          )
        }
      />
    </>
  )
}
