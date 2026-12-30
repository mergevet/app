import { existsSync, readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { initSentry, isValidSentryDsn, sentryEnabled } from './sentry'

const DASHBOARD_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

function readDashboardText(relativePath: string): string {
  return readFileSync(resolve(DASHBOARD_ROOT, relativePath), 'utf-8')
}

describe('SPA boot fallback and HTML cache policy', () => {
  it('ships a non-blank boot fallback with a cache-busting reload', () => {
    const html = readDashboardText('index.html')

    // Loading content is inside #app, so a bundle load failure can never
    // render an empty dark page, and a successful mount replaces it.
    expect(html).toContain('<div id="vf-boot" role="status">')
    expect(html).toContain('Loading MergeVet')
    expect(html).toContain('<noscript>')

    // The watchdog fires on hashed-asset load errors and after a timeout,
    // and the reload bypasses stale cached HTML with a version query.
    expect(html).toContain("source.indexOf('/assets/')")
    expect(html).toContain('window.setTimeout(showBootError, 8000)')
    expect(html).toContain("url.searchParams.set('v', String(Date.now()))")
    expect(html).toContain('Reload MergeVet')
  })

  it('never caches the SPA shell, keeps hashed assets immutable, and no-stores asset 404s', () => {
    const nginx = readDashboardText('nginx.conf')

    const shellBlock = nginx.match(/location\s+\/\s*\{([\s\S]*?)\n\s*\}/)?.[1] ?? ''
    expect(shellBlock).toContain('add_header Cache-Control "no-store" always;')
    expect(shellBlock).toContain('add_header CDN-Cache-Control "no-store" always;')
    expect(shellBlock).not.toContain('no-cache')

    const assetsBlock = nginx.match(/location\s+\^~\s+\/assets\/\s*\{([\s\S]*?)\n\s*\}/)?.[1] ?? ''
    expect(assetsBlock).toContain(
      'add_header Cache-Control "public, max-age=31536000, immutable";',
    )
    expect(assetsBlock).toContain('error_page 404 = @assets_not_found;')
    expect(assetsBlock).toContain('try_files $uri =404;')
    expect(assetsBlock).not.toContain('/index.html')

    const notFoundBlock = nginx.match(/location\s+@assets_not_found\s*\{([\s\S]*?)\n\s*\}/)?.[1] ?? ''
    expect(notFoundBlock).toContain('add_header Cache-Control "no-store" always;')
    expect(notFoundBlock).toContain('add_header CDN-Cache-Control "no-store" always;')
    expect(notFoundBlock).toContain('return 404;')
  })

  it('keeps the previous build assets for one generation during deploys', () => {
    const dockerfile = readDashboardText('Dockerfile')

    expect(dockerfile).toContain('COPY --from=build /app/previous-assets/ /usr/share/nginx/html/assets/')
    expect(dockerfile).toContain('rm -f previous-assets/.gitkeep')
    // The manifest unions current and retained generations so stale
    // cached HTML keeps finding its bundles across multiple deploys.
    expect(dockerfile).toContain('{ ls dist/assets; ls previous-assets; } | sort -u > dist/asset-manifest.txt')
    expect(existsSync(resolve(DASHBOARD_ROOT, 'previous-assets/.gitkeep'))).toBe(true)
  })

  it('fails open when the Sentry DSN is empty or invalid', () => {
    expect(isValidSentryDsn('')).toBe(false)
    expect(isValidSentryDsn('not-a-dsn')).toBe(false)
    expect(isValidSentryDsn('ftp://key@example.invalid/1')).toBe(false)
    expect(isValidSentryDsn('https://key-name@example.invalid/1')).toBe(false)
    expect(isValidSentryDsn('https://key@example.invalid/not-a-project')).toBe(false)
    expect(isValidSentryDsn('https://key@example.invalid/sentry/7')).toBe(true)
    expect(isValidSentryDsn('https://key@example.invalid/1')).toBe(true)
    expect(initSentry('')).toBe(false)
    expect(initSentry('   ')).toBe(false)
    expect(initSentry('not-a-dsn')).toBe(false)
    expect(initSentry('https://key-name@example.invalid/1')).toBe(false)
    expect(initSentry('https://key@example.invalid/not-a-project')).toBe(false)
    expect(sentryEnabled()).toBe(false)
  })

  it('does not let an empty dashboard DSN alias shadow the configured DSN', async () => {
    const previousPublic = process.env.NEXT_PUBLIC_SENTRY_DSN_DASHBOARD
    const previousServer = process.env.SENTRY_DSN_DASHBOARD
    process.env.NEXT_PUBLIC_SENTRY_DSN_DASHBOARD = ''
    process.env.SENTRY_DSN_DASHBOARD = 'https://key@example.invalid/7'
    try {
      const factory = (await import('../vite.config')).default as unknown as (env: {
        command: string
        mode: string
      }) => { define?: Record<string, string> }
      const resolved = factory({ command: 'build', mode: 'production' })
      expect(resolved.define?.__SENTRY_DSN_DASHBOARD__).toBe(JSON.stringify('https://key@example.invalid/7'))
    } finally {
      if (previousPublic === undefined) delete process.env.NEXT_PUBLIC_SENTRY_DSN_DASHBOARD
      else process.env.NEXT_PUBLIC_SENTRY_DSN_DASHBOARD = previousPublic
      if (previousServer === undefined) delete process.env.SENTRY_DSN_DASHBOARD
      else process.env.SENTRY_DSN_DASHBOARD = previousServer
    }
  })

  it('blocks the internal sentry test route in nginx', () => {
    const nginx = readDashboardText('nginx.conf')

    expect(nginx).toMatch(/location = \/v1\/internal\/sentry-test \{\s*return 404;\s*\}/)
  })
})
