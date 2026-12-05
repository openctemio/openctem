'use client'

import { RouteErrorCard } from '@/features/shared/components/route-error-card'

export default function PrioritizationError({
  error,
  reset,
}: {
  error: Error & { digest?: string }
  reset: () => void
}) {
  return <RouteErrorCard error={error} reset={reset} route="/prioritization" />
}
