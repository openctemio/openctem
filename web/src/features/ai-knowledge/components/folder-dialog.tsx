'use client'

import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'

import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { DialogSubmitError } from '@/components/ui/dialog-submit-error'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { OptionCards } from '@/components/ui/option-cards'
import { useTranslation } from '@/context/i18n-provider'
import { useGroups } from '@/features/access-control/api/use-groups'
import { TeamPicker } from '@/features/organization/components/team-picker'
import { useDiscardPrompt } from '@/features/shared/components/forms'
import { getErrorMessage } from '@/lib/api/error-handler'

import { restrictedNote } from '../lib/file-state'
import {
  knowledge,
  type KnowledgeDataClass,
  type KnowledgeSource,
  type KnowledgeVisibility,
} from '../api/use-ai-knowledge'

/** Making a folder: its name and the two questions, asked once. */
export function FolderDialog({
  onClose,
  onCreated,
}: {
  onClose: () => void
  onCreated: (folder: KnowledgeSource) => void
}) {
  const { t } = useTranslation()
  const { groups, isLoading } = useGroups(undefined, true)
  const [name, setName] = useState('')
  const [readers, setReaders] = useState<KnowledgeVisibility>('organization')
  const [teams, setTeams] = useState<string[]>([])
  const [dataClass, setDataClass] = useState<KnowledgeDataClass>('internal')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const { requestClose, prompt } = useDiscardPrompt(
    () => name.trim() !== '' || readers !== 'organization' || dataClass !== 'internal',
    onClose
  )

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (name.trim() === '') {
      setError(t('settings.ai.knowledge.folder.needName', 'Give the folder a name.'))
      return
    }
    if (readers === 'teams' && teams.length === 0) {
      setError(t('settings.ai.knowledge.folder.needTeam', 'Choose at least one team.'))
      return
    }
    setBusy(true)
    setError(null)
    try {
      const made = await knowledge.createSource({
        name: name.trim(),
        description: '',
        visibility: readers,
        data_class: dataClass,
        team_ids: readers === 'teams' ? teams : [],
      })
      onCreated(made)
    } catch (err) {
      setError(getErrorMessage(err))
      setBusy(false)
    }
  }

  return (
    <Dialog open onOpenChange={(o) => !o && !busy && requestClose()}>
      <DialogContent size="md" guardUnsaved={false}>
        <form onSubmit={submit} className="contents">
          <DialogHeader>
            <DialogTitle>{t('settings.ai.knowledge.folder.title', 'New folder')}</DialogTitle>
            <DialogDescription>
              {t(
                'settings.ai.knowledge.folder.desc',
                'Every file in it follows these two answers.'
              )}
            </DialogDescription>
          </DialogHeader>
          <DialogBody className="grid gap-5">
            <div className="grid gap-2">
              <Label htmlFor="folder-name">{t('settings.ai.knowledge.name', 'Name')}</Label>
              <Input
                id="folder-name"
                value={name}
                maxLength={120}
                autoFocus
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <div className="grid gap-2">
              <Label id="folder-readers">
                {t('settings.ai.knowledge.folder.readers', 'Who may read it')}
              </Label>
              <OptionCards<KnowledgeVisibility>
                labelledBy="folder-readers"
                value={readers}
                onChange={setReaders}
                options={[
                  {
                    key: 'organization',
                    label: t('settings.ai.knowledge.everyone', 'Everyone'),
                    hint: t(
                      'settings.ai.knowledge.folder.everyoneHint',
                      'Such as severity rules for the whole organization.'
                    ),
                  },
                  {
                    key: 'teams',
                    label: t('settings.ai.knowledge.folder.teams', 'Only some teams'),
                    hint: t(
                      'settings.ai.knowledge.folder.teamsHint',
                      'Such as the network zones of one team.'
                    ),
                  },
                ]}
              />
              {readers === 'teams' && (
                <TeamPicker
                  teams={groups}
                  selected={teams}
                  onChange={setTeams}
                  loading={isLoading}
                  labelledBy="folder-readers"
                />
              )}
            </div>
            <div className="grid gap-2">
              <Label id="folder-class">
                {t('settings.ai.knowledge.folder.sensitivity', 'How sensitive is it')}
              </Label>
              <OptionCards<KnowledgeDataClass>
                labelledBy="folder-class"
                value={dataClass}
                onChange={setDataClass}
                options={[
                  {
                    key: 'internal',
                    label: t('settings.ai.knowledge.folder.normal', 'Normal'),
                    hint: t(
                      'settings.ai.knowledge.folder.normalHint',
                      'Such as rules and how systems work.'
                    ),
                  },
                  {
                    key: 'restricted',
                    label: t('settings.ai.knowledge.folder.sensitive', 'Sensitive'),
                    hint: t(
                      'settings.ai.knowledge.folder.sensitiveHint',
                      'Such as open weaknesses; only AI agents allowed sensitive text read it.'
                    ),
                  },
                ]}
              />
              {dataClass === 'restricted' && (
                <p className="text-sm text-muted-foreground">{restrictedNote(t, readers)}</p>
              )}
            </div>
          </DialogBody>
          <DialogSubmitError message={error} />
          <DialogFooter>
            <Button type="button" variant="outline" disabled={busy} onClick={onClose}>
              {t('common.cancel', 'Cancel')}
            </Button>
            <Button type="submit" disabled={busy}>
              {busy
                ? t('settings.ai.knowledge.creating', 'Creating…')
                : t('settings.ai.knowledge.create', 'Create')}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
      {prompt}
    </Dialog>
  )
}

/** Renames a file or a folder. */
export function RenameDialog({
  title,
  description,
  value,
  maxLength,
  onSubmit,
  onClose,
}: {
  title: string
  description?: string
  value: string
  maxLength: number
  onSubmit: (name: string) => Promise<unknown>
  onClose: () => void
}) {
  const { t } = useTranslation()
  const [name, setName] = useState(value)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const { requestClose, prompt } = useDiscardPrompt(() => name !== value, onClose)
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    const next = name.trim()
    if (next === value) return onClose()
    if (!next) {
      setError(t('settings.ai.knowledge.needName', 'Give it a name.'))
      return
    }
    setBusy(true)
    setError(null)
    try {
      await onSubmit(next)
      toast.success(t('settings.ai.knowledge.renamed', 'Renamed'))
      onClose()
    } catch (err) {
      setError(getErrorMessage(err))
      setBusy(false)
    }
  }
  return (
    <Dialog open onOpenChange={(o) => !o && !busy && requestClose()}>
      <DialogContent size="sm" guardUnsaved={false}>
        <form onSubmit={submit} className="contents">
          <DialogHeader>
            <DialogTitle>{title}</DialogTitle>
            {description && <DialogDescription>{description}</DialogDescription>}
          </DialogHeader>
          <DialogBody className="grid gap-2">
            <Label htmlFor="rename">{t('settings.ai.knowledge.name', 'Name')}</Label>
            <Input
              id="rename"
              value={name}
              maxLength={maxLength}
              autoFocus
              onChange={(e) => setName(e.target.value)}
            />
          </DialogBody>
          <DialogSubmitError message={error} />
          <DialogFooter>
            <Button type="button" variant="outline" disabled={busy} onClick={onClose}>
              {t('common.cancel', 'Cancel')}
            </Button>
            <Button type="submit" disabled={busy}>
              {t('settings.ai.knowledge.rename', 'Rename')}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
      {prompt}
    </Dialog>
  )
}
