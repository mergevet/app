import posthog from 'posthog-js'

// PostHog product analytics (project 857580, US Cloud). The project key is a
// public write-only client key, safe to ship in the bundle; env vars override
// it per deployment and VITE_POSTHOG_KEY=off disables capture.
const DEFAULT_POSTHOG_KEY = 'phc_CCTm8EioAQWhJtP46F6XzdiBqn5eUNpc8rFAxaY2ou6x'
const DEFAULT_POSTHOG_HOST = 'https://us.i.posthog.com'

const SENSITIVE_KEY =
  /(token|secret|password|passwd|api[_-]?key|authorization|credential|diff|source[_-]?code|file[_-]?content|private[_-]?key)/i
const SECRET_VALUE =
  /(vf_live_[A-Za-z0-9_-]+|phc_[A-Za-z0-9_-]+|gh[pousr]_[A-Za-z0-9_-]+|github_pat_[A-Za-z0-9_-]+|sk-[A-Za-z0-9_-]{8,}|Bearer\s+[A-Za-z0-9._-]+|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----)/g
const MAX_STRING_LENGTH = 500

export function scrubString(value: string): string {
  // Reset lastIndex: SECRET_VALUE is a shared global regex.
  SECRET_VALUE.lastIndex = 0
  const redacted = value.replace(SECRET_VALUE, '[REDACTED]')
  // Redact before truncating, then drop any partial secret prefix the cut
  // may have exposed at the tail.
  return redacted
    .slice(0, MAX_STRING_LENGTH)
    .replace(/(vf_live_|phc_|gh[pousr]_|github_pat_|sk-|Bearer\s+)[A-Za-z0-9._-]*$/, '[REDACTED]')
}

function scrubUrl(value: string): string {
  try {
    const url = new URL(value, 'https://mergevet.com')
    for (const key of [...url.searchParams.keys()]) {
      if (SENSITIVE_KEY.test(key)) url.searchParams.set(key, '[REDACTED]')
    }
    return scrubString(url.toString())
  } catch {
    return scrubString(value)
  }
}

/** Remove secret-shaped keys/values and cap string sizes before any event leaves the browser. */
export function scrubProperties(
  properties: Record<string, unknown>,
): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(properties)) {
    if (SENSITIVE_KEY.test(key)) continue
    if (typeof value === 'string') {
      out[key] = /url|referrer/i.test(key) ? scrubUrl(value) : scrubString(value)
    } else if (Array.isArray(value)) {
      out[key] = value.slice(0, 20).map((item) =>
        typeof item === 'string' ? scrubString(item) : item,
      )
    } else {
      out[key] = value
    }
  }
  return out
}

type NavigatorSignals = Readonly<{
  doNotTrack?: string | null
  globalPrivacyControl?: boolean
}>

/** Respect Do Not Track and Global Privacy Control opt-out signals. */
export function analyticsAllowed(nav: NavigatorSignals): boolean {
  if (nav.doNotTrack === '1' || nav.doNotTrack === 'yes') return false
  if (nav.globalPrivacyControl === true) return false
  return true
}

let initialized = false
let identifiedUserId: string | null = null

const FUNNEL_PATHS = new Set([
  '/signup',
  '/login',
  '/review',
  '/pricing',
  '/workspace',
  '/audit',
  '/docs',
])

function installCtaTracking(): void {
  document.addEventListener(
    'click',
    (event) => {
      const target = event.target instanceof Element ? event.target : null
      const el = target?.closest<HTMLElement>('a[href], button')
      if (!el) return
      const explicit = el.dataset.phEvent
      let targetPath: string | undefined
      if (el instanceof HTMLAnchorElement) {
        try {
          const url = new URL(el.href, window.location.origin)
          if (url.origin === window.location.origin) targetPath = url.pathname
        } catch {
          targetPath = undefined
        }
      }
      if (!explicit && !(targetPath && FUNNEL_PATHS.has(targetPath))) return
      captureEvent(explicit ?? 'cta_clicked', {
        target_path: targetPath,
        label: scrubString((el.textContent ?? '').trim().replace(/\s+/g, ' ')).slice(0, 80),
        page_path: window.location.pathname,
      })
    },
    { capture: true, passive: true },
  )
}

export function initPostHog(): boolean {
  if (initialized) return true
  if (typeof window === 'undefined') return false
  if (!analyticsAllowed(navigator as NavigatorSignals)) return false
  const env = import.meta.env as Record<string, string | undefined>
  const key = env.VITE_POSTHOG_KEY || DEFAULT_POSTHOG_KEY
  if (key === 'off') return false
  const host = env.VITE_POSTHOG_HOST || DEFAULT_POSTHOG_HOST
  posthog.init(key, {
    api_host: host,
    ui_host: 'https://us.posthog.com',
    autocapture: true,
    capture_pageview: 'history_change',
    capture_pageleave: true,
    enable_heatmaps: true,
    capture_dead_clicks: true,
    capture_exceptions: true,
    capture_performance: { web_vitals: true, network_timing: true },
    person_profiles: 'identified_only',
    respect_dnt: true,
    persistence: 'localStorage+cookie',
    cross_subdomain_cookie: false,
    disable_session_recording: false,
    session_recording: {
      maskAllInputs: true,
      maskTextSelector:
        'pre, code, textarea, [data-ph-mask], .ph-mask, input[type="file"]',
      blockSelector: '[data-ph-block], .ph-no-capture',
      recordCrossOriginIframes: false,
      recordHeaders: false,
      recordBody: false,
      streamNetworkBody: false,
    },
    before_send: (event) => {
      if (!event) return null
      event.properties = scrubProperties(event.properties ?? {})
      return event
    },
  })
  initialized = true
  installCtaTracking()
  return true
}

export function captureEvent(
  name: string,
  properties: Record<string, unknown> = {},
): void {
  if (!initialized) return
  try {
    posthog.capture(name, scrubProperties(properties))
  } catch {
    // Analytics must never break the product.
  }
}

/** Identify by opaque user id only — never email or display name. */
export function identifyUser(userId: string | null | undefined): void {
  if (!initialized) return
  try {
    if (userId) {
      if (identifiedUserId !== userId) {
        posthog.identify(userId)
        identifiedUserId = userId
      }
    } else if (identifiedUserId) {
      posthog.reset()
      identifiedUserId = null
    }
  } catch {
    // Analytics must never break the product.
  }
}

export function isFeatureEnabled(flag: string): boolean | undefined {
  if (!initialized) return undefined
  try {
    return posthog.isFeatureEnabled(flag)
  } catch {
    return undefined
  }
}

export function onFeatureFlags(callback: () => void): void {
  if (!initialized) return
  try {
    posthog.onFeatureFlags(callback)
  } catch {
    // Analytics must never break the product.
  }
}
