'use client'

/**
 * Add a bug-bounty program (RFC-065 §5, §15): choose where its scope comes
 * from (entered by hand or a scope file), preview what the import creates,
 * accept the program's rules and scope, import. Private and invite-only
 * programs need no link and no credential.
 */

import { useRouter } from 'next/navigation'
import Link from '@/components/link'
import { toast } from 'sonner'
import { Main } from '@/components/layout'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { X } from 'lucide-react'
import { NoAccessState, PageHeader, PageStack } from '@/features/shared'
import { Permission, useHasPermission } from '@/lib/permissions'
import { ProgramForm, importProgram, invalidatePrograms } from '@/features/programs'

export default function NewProgramPage() {
  const { t } = useTranslation()
  const router = useRouter()
  const canWrite = useHasPermission(Permission.ProgramsWrite)
  // Without programs:write the form could only fail at submit.
  if (!canWrite) {
    return (
      <Main>
        <PageStack>
          <PageHeader title={t('programs.new.title', 'Import program')} />
          <NoAccessState title={t('programs.new.title', 'Import program')} />
        </PageStack>
      </Main>
    )
  }
  return (
    <Main>
      <PageStack>
        <PageHeader
          title={t('programs.new.title', 'Import program')}
          description={t(
            'programs.new.descriptionSources',
            "Enter the scope by hand or import the scope file from the program page. In-scope targets become scope entries that take effect when you accept the program rules; out-of-scope items only block this program's own entries and never change your own scope."
          )}
        >
          <Button asChild variant="outline" size="sm">
            <Link href="/programs">
              <X aria-hidden />
              {t('common.cancel', 'Cancel')}
            </Link>
          </Button>
        </PageHeader>
        <ProgramForm
          submitLabel={t('programs.new.submit', 'Accept and import')}
          onSubmit={importProgram}
          onDone={(change) => {
            void invalidatePrograms()
            toast.success(t('programs.new.done', 'Program imported'))
            router.push(`/programs/${change.program.id}`)
          }}
        />
      </PageStack>
    </Main>
  )
}
