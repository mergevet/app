import { describe, expect, it } from 'vitest'

import { analyticsAllowed, scrubProperties, scrubString } from './posthog'

describe('posthog scrubbing', () => {
  it('drops sensitive keys and redacts secret-shaped values', () => {
    const out = scrubProperties({
      plan: 'pro',
      api_key: 'vf_live_abc123',
      diff: 'secret code',
      note: 'key vf_live_abc123 and Bearer xyz.123',
      $current_url: 'https://mergevet.com/reset-password?token=abc&next=/review',
    })
    expect(out.plan).toBe('pro')
    expect(out).not.toHaveProperty('api_key')
    expect(out).not.toHaveProperty('diff')
    expect(String(out.note)).not.toContain('vf_live_abc123')
    expect(String(out.note)).not.toContain('xyz.123')
    expect(String(out.$current_url)).not.toContain('token=abc')
    expect(String(out.$current_url)).toContain('next=')
  })

  it('scrubs repeated calls and tail-split secret prefixes', () => {
    for (let i = 0; i < 3; i++) {
      expect(scrubString('k vf_live_abc123')).not.toContain('vf_live_abc123')
    }
    const tail = scrubString('a'.repeat(495) + ' vf_live_abc123xyz')
    expect(tail).not.toContain('vf_live_')
  })

  it('caps long strings', () => {
    expect(scrubString('a'.repeat(2000)).length).toBeLessThanOrEqual(500)
  })
})

describe('analyticsAllowed', () => {
  it('respects DNT and GPC', () => {
    expect(analyticsAllowed({})).toBe(true)
    expect(analyticsAllowed({ doNotTrack: '1' })).toBe(false)
    expect(analyticsAllowed({ globalPrivacyControl: true })).toBe(false)
  })
})
