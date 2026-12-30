import * as Sentry from '@sentry/browser'

declare const __SENTRY_DSN_DASHBOARD__: string | undefined
declare const __SENTRY_ENVIRONMENT__: string | undefined

let initialized = false

export function isValidSentryDsn(value: string): boolean {
  let parsed: URL
  try {
    parsed = new URL(value)
  } catch {
    return false
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return false
  if (!/^\w+$/.test(parsed.username) || !parsed.hostname) return false
  if (parsed.search || parsed.hash) return false
  const segments = parsed.pathname.split('/').filter((segment) => segment.length > 0)
  const projectId = segments.at(-1) ?? ''
  return /^\d+$/.test(projectId)
}

// Fail-open: an empty or invalid DSN leaves Sentry disabled without throwing.
export function initSentry(
  dsn: string = typeof __SENTRY_DSN_DASHBOARD__ === 'string' ? __SENTRY_DSN_DASHBOARD__ : '',
): boolean {
  const candidate = (dsn ?? '').trim()
  if (!candidate) return false
  if (initialized) return true
  if (!isValidSentryDsn(candidate)) return false
  try {
    const environment =
      (typeof __SENTRY_ENVIRONMENT__ === 'string' && __SENTRY_ENVIRONMENT__.trim()) || 'production'
    const client = Sentry.init({
      dsn: candidate,
      environment,
      // Errors only: avoids transaction volume and overhead for a static SPA.
      tracesSampleRate: 0,
    })
    if (!client?.getDsn()) return false
    initialized = true
    return true
  } catch {
    return false
  }
}

export function sentryEnabled(): boolean {
  return initialized
}
