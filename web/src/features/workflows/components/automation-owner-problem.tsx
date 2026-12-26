'use client'

import { useTranslation } from '@/context/i18n-provider'
import { useWorkflow } from '@/lib/api/workflow-hooks'
import type { WorkflowOwnerProblem } from '@/lib/api/workflow-types'
import { usePermissionLabel } from '@/lib/use-permission-label'

/** Why a step of the live version is refused, and who can fix it. */
export function AutomationOwnerProblem({ problem }: { problem?: WorkflowOwnerProblem }) {
  const { t } = useTranslation()
  const permission = usePermissionLabel()
  if (!problem) return null
  const step = problem.step_name || problem.node_key
  const vars = { step, permission: problem.permission ? permission(problem.permission) : '' }
  return (
    <div
      className="space-y-1 rounded-md border border-warning/40 px-3 py-2 text-sm"
      role="status"
      data-testid="owner-problem"
    >
      <p>
        {problem.reason === 'lacks_permission'
          ? t(
              'automations.owner.lacksPermission',
              'The step "{step}" does not run: the owner of this automation does not have the permission "{permission}".',
              vars
            )
          : problem.reason === 'left'
            ? t(
                'automations.owner.left',
                'The step "{step}" does not run: the owner of this automation is no longer an active member.',
                vars
              )
            : t(
                'automations.owner.none',
                'The step "{step}" does not run: this automation has no owner.',
                vars
              )}
      </p>
      <p className="text-muted-foreground">
        {problem.reason === 'lacks_permission'
          ? t(
              'automations.owner.fixPermission',
              'An administrator can give the owner this permission. Or a person who has it switches the automation off and on again and becomes its owner.'
            )
          : t(
              'automations.owner.fixOwner',
              'A person who may run its steps switches the automation off and on again and becomes its owner.'
            )}
      </p>
    </div>
  )
}

/** The same for an automation from a list, which does not say it. */
export function AutomationOwnerProblemOf({ workflowId }: { workflowId: string }) {
  const { data } = useWorkflow(workflowId)
  return <AutomationOwnerProblem problem={data?.owner_problem} />
}
