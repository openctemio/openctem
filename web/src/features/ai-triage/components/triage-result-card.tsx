'use client'

import { cn } from '@/lib/utils'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Tag } from '@/components/ui/tag'
import { Progress } from '@/components/ui/progress'
import { Separator } from '@/components/ui/separator'
import { AlertTriangle, Shield, Target, FileWarning, Clock, Bot, XCircle } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { AnswerBody } from '@/features/ai-checks/components/answer-panel'
import { AIBadge } from '@/features/shared/components/ai-badge'
import { TriageStatusBadge } from './triage-status-badge'
import { notFiledMessage, triageFailureMessage } from '../lib/messages'
import {
  SEVERITY_BADGE_LIGHT,
  SEVERITY_TEXT_COLORS,
  type SeverityLevel,
} from '@/lib/severity-colors'
import type { AITriageResult, Exploitability } from '../types'
import { EXPLOITABILITY_CONFIG, EFFORT_CONFIG } from '../types'
import { formatDateTime } from '@/lib/app-locale'

interface TriageResultCardProps {
  result: AITriageResult
  className?: string
}

export function TriageResultCard({ result, className }: TriageResultCardProps) {
  const { t } = useTranslation()
  const formatDate = (dateStr: string) => {
    return formatDateTime(new Date(dateStr))
  }

  const getSeverityColor = (severity: string | undefined) => {
    if (!severity) return 'bg-muted text-muted-foreground'
    return (
      SEVERITY_BADGE_LIGHT[severity.toLowerCase() as SeverityLevel] ??
      'bg-muted text-muted-foreground'
    )
  }

  const getRiskScoreColor = (score: number) => {
    if (score >= 80) return SEVERITY_TEXT_COLORS.critical
    if (score >= 60) return SEVERITY_TEXT_COLORS.high
    if (score >= 40) return SEVERITY_TEXT_COLORS.medium
    return 'text-success'
  }

  const getFPColor = (likelihood: number) => {
    if (likelihood >= 0.7) return 'text-success' // High FP = likely safe
    if (likelihood >= 0.3) return SEVERITY_TEXT_COLORS.medium
    return SEVERITY_TEXT_COLORS.critical // Low FP = likely real
  }

  if (result.status === 'pending' || result.status === 'processing') {
    return (
      <Card className={cn('', className)}>
        <CardContent className="pt-6">
          <div className="flex flex-col items-center justify-center py-8 text-center">
            <Bot className="h-12 w-12 text-muted-foreground mb-4 animate-pulse" />
            <h3 className="mb-2 text-section">
              {result.status === 'pending'
                ? t('findings.aiTriage.card.pendingTitle', 'Triage pending')
                : t('findings.aiTriage.card.analyzingTitle', 'Analyzing finding...')}
            </h3>
            <p className="text-sm text-muted-foreground">
              {result.status === 'pending'
                ? t(
                    'findings.aiTriage.card.pendingBody',
                    'AI triage has been queued and will start shortly.'
                  )
                : t(
                    'findings.aiTriage.card.analyzingBody',
                    'The AI is analyzing this finding. This may take a moment.'
                  )}
            </p>
            <TriageStatusBadge status={result.status} className="mt-4" />
          </div>
        </CardContent>
      </Card>
    )
  }

  if (result.status === 'failed') {
    return (
      <Card className={cn('border-destructive/40', className)}>
        <CardContent className="pt-6">
          <div className="flex flex-col items-center justify-center py-8 text-center">
            <XCircle className="h-12 w-12 text-destructive mb-4" />
            <h3 className="mb-2 text-section">
              {t('findings.aiTriage.card.failedTitle', 'Triage failed')}
            </h3>
            <p className="text-sm text-muted-foreground mb-4">
              {triageFailureMessage(t, result.errorCode, result.llmModel)}
            </p>
            <TriageStatusBadge status={result.status} />
          </div>
        </CardContent>
      </Card>
    )
  }

  return (
    <Card className={className}>
      <CardHeader className="pb-3">
        <div className="flex items-center justify-between">
          <CardTitle className="flex items-center gap-2">
            <Bot className="h-5 w-5" />
            {t('findings.aiTriage.card.title', 'AI triage analysis')}
          </CardTitle>
          <div className="flex items-center gap-2">
            <AIBadge source="ai_builtin" />
            <TriageStatusBadge status={result.status} />
          </div>
        </div>
        <div className="flex items-center gap-4 text-xs text-muted-foreground mt-2">
          <span className="flex items-center gap-1">
            <Clock className="h-3 w-3" />
            {formatDate(result.createdAt)}
          </span>
          {result.llmProvider && (
            <span>
              {result.llmProvider}/{result.llmModel}
            </span>
          )}
        </div>
      </CardHeader>

      <CardContent className="space-y-6">
        {/* Summary */}
        {result.summary && (
          <div>
            <p className="text-sm leading-relaxed">{result.summary}</p>
          </div>
        )}

        {result.answer && <AnswerBody answer={result.answer} />}

        {result.notFiled && (
          <p className="text-sm text-muted-foreground">{notFiledMessage(t, result.notFiled)}</p>
        )}

        <Separator />

        {/* Key Metrics */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          {/* Severity Assessment */}
          <div className="space-y-1">
            <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
              <AlertTriangle className="h-3.5 w-3.5" />
              {t('findings.aiTriage.card.severity', 'Severity')}
            </div>
            <Badge className={cn('capitalize', getSeverityColor(result.severityAssessment))}>
              {result.severityAssessment || t('findings.aiTriage.card.unknown', 'Unknown')}
            </Badge>
          </div>

          {/* Risk Score */}
          <div className="space-y-1">
            <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
              <Target className="h-3.5 w-3.5" />
              {t('findings.aiTriage.card.riskScore', 'Risk score')}
            </div>
            <div className="flex items-center gap-2">
              <span
                className={cn('text-xl font-semibold', getRiskScoreColor(result.riskScore || 0))}
              >
                {result.riskScore ?? '-'}
              </span>
              <span className="text-xs text-muted-foreground">/100</span>
            </div>
          </div>

          {/* Exploitability */}
          <div className="space-y-1">
            <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
              <Shield className="h-3.5 w-3.5" />
              {t('findings.aiTriage.card.exploitability', 'Exploitability')}
            </div>
            {result.exploitability && (
              <Tag
                variant="plain"
                level={EXPLOITABILITY_CONFIG[result.exploitability as Exploitability]?.level}
                label={t(
                  `findings.aiTriage.exploitability.${result.exploitability}`,
                  EXPLOITABILITY_CONFIG[result.exploitability as Exploitability]?.label ??
                    result.exploitability
                )}
              />
            )}
          </div>

          {/* False Positive: the answer above says it, where there is one */}
          <div className={cn('space-y-1', result.answer && 'hidden')}>
            <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
              <FileWarning className="h-3.5 w-3.5" />
              {t('findings.aiTriage.card.falsePositive', 'False positive')}
            </div>
            {!result.answer && result.falsePositiveLikelihood !== undefined && (
              <span
                className={cn('text-sm font-medium', getFPColor(result.falsePositiveLikelihood))}
              >
                {Math.round(result.falsePositiveLikelihood * 100)}%
              </span>
            )}
          </div>
        </div>

        {/* Priority */}
        {result.priorityRank !== undefined && (
          <div className="space-y-2">
            <div className="flex items-center justify-between text-sm">
              <span className="text-muted-foreground">
                {t('findings.aiTriage.card.priorityRank', 'Priority rank')}
              </span>
              <span className="font-medium">{result.priorityRank}/100</span>
            </div>
            <Progress value={result.priorityRank} className="h-2" />
          </div>
        )}

        {/* Justification */}
        {result.severityJustification && (
          <div className="space-y-2">
            <h4 className="text-sm font-medium">
              {t('findings.aiTriage.card.severityJustification', 'Severity justification')}
            </h4>
            <p className="text-sm text-muted-foreground leading-relaxed">
              {result.severityJustification}
            </p>
          </div>
        )}

        {/* Business Impact */}
        {result.businessImpact && (
          <div className="space-y-2">
            <h4 className="text-sm font-medium">
              {t('findings.aiTriage.card.businessImpact', 'Business impact')}
            </h4>
            <p className="text-sm text-muted-foreground leading-relaxed">{result.businessImpact}</p>
          </div>
        )}

        {/* Remediation Steps */}
        {result.remediationSteps && result.remediationSteps.length > 0 && (
          <div className="space-y-3">
            <h4 className="text-sm font-medium">
              {t('findings.aiTriage.card.remediationSteps', 'Remediation steps')}
            </h4>
            <div className="space-y-2">
              {result.remediationSteps.map((step, index) => (
                <div key={index} className="flex gap-3 text-sm">
                  <div className="flex-shrink-0 w-6 h-6 rounded-full bg-muted flex items-center justify-center text-xs font-medium">
                    {step.step}
                  </div>
                  <div className="flex-1 space-y-1">
                    <p>{step.description}</p>
                    <Tag
                      level={EFFORT_CONFIG[step.effort]?.level}
                      label={t(
                        `findings.aiTriage.effort.${step.effort}`,
                        EFFORT_CONFIG[step.effort]?.label || step.effort
                      )}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Related CVEs/CWEs */}
        {(result.relatedCves?.length || result.relatedCwes?.length) && (
          <div className="flex flex-wrap gap-2">
            {result.relatedCves?.map((cve) => (
              <Badge key={cve} variant="secondary" className="text-xs">
                {cve}
              </Badge>
            ))}
            {result.relatedCwes?.map((cwe) => (
              <Badge key={cwe} variant="outline" className="text-xs">
                {cwe}
              </Badge>
            ))}
          </div>
        )}

        {/* Token Usage (Collapsed) */}
        {(result.promptTokens || result.completionTokens) && (
          <div className="text-xs text-muted-foreground border-t pt-3">
            {t(
              'findings.aiTriage.card.tokensUsed',
              'Tokens used: {input} input + {output} output = {total} total',
              {
                input: result.promptTokens ?? 0,
                output: result.completionTokens ?? 0,
                total: (result.promptTokens || 0) + (result.completionTokens || 0),
              }
            )}
          </div>
        )}
      </CardContent>
    </Card>
  )
}
