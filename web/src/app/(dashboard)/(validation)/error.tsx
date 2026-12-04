'use client'

import { RouteErrorCard } from '@/features/shared/components/route-error-card'

export default function ValidationError({
  error,
  reset,
}: {
  error: Error & { digest?: string }
  reset: () => void
}) {
  return <RouteErrorCard error={error} reset={reset} route="/validation" />
}
