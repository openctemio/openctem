/**
 * The empty page the sign-in test pop-up opens on (lib/sign-in-test-window.ts).
 * Its policy is set in src/proxy.ts.
 */
import { signInTestWindowResponse } from '@/lib/sign-in-test-window'

export const dynamic = 'force-dynamic'

export function GET() {
  return signInTestWindowResponse()
}
