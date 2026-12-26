import { getApiBaseUrl } from '@/lib/api/client'

/**
 * Saves the skills as a zip file: the whole package, or one skill for an
 * application that takes one skill for each file. The server has them built
 * in, so this works without internet access.
 */
export async function downloadSkills(skill?: string): Promise<void> {
  const query = skill ? `?skill=${encodeURIComponent(skill)}` : ''
  const res = await fetch(`${getApiBaseUrl()}/api/v1/mcp-access/skills${query}`, {
    credentials: 'include',
  })
  if (!res.ok) throw new Error(`Download failed (HTTP ${res.status})`)
  const objectUrl = URL.createObjectURL(await res.blob())
  try {
    const a = document.createElement('a')
    a.href = objectUrl
    a.download = `${skill ?? 'openctem-skills'}.zip`
    a.click()
  } finally {
    URL.revokeObjectURL(objectUrl)
  }
}
