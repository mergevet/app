import { readFileSync } from 'node:fs'
import { afterEach, describe, expect, it } from 'vitest'
import { resetAuthClientState, setCachedAuthUser } from './auth-client'
import { routeForPath } from './landing'
import {
  mountPricingPage,
  PRICING_COMPARISON_ROWS,
  PRICING_FAQS,
  PRICING_TIERS,
  resolvePricingTierCta,
} from './pricing-page'

afterEach(() => {
  resetAuthClientState()
})


describe('pricing-page data and commercial tier guarantees', () => {
  it('exposes three stack-aligned SaaS tiers (Free $0, Pro $15, Team $30) with Sign Up CTAs', () => {
    expect(PRICING_TIERS.length).toBe(3)
    expect(PRICING_TIERS.map((tier) => tier.price)).toEqual(['$0', '$15', '$30'])
    expect(PRICING_TIERS.map((tier) => tier.ctaLabel)).toEqual([
      'Sign Up Free →',
      'Upgrade to Pro →',
      'Upgrade to Team →',
    ])
    for (const tier of PRICING_TIERS) {
      expect(tier.bullets.length).toBeGreaterThanOrEqual(5)
      if (tier.ctaExternal) {
        expect(tier.ctaHref).toMatch(/^https:\/\//)
      }
    }

    const hrefs = PRICING_TIERS.map((tier) => tier.ctaHref)
    expect(hrefs).toEqual(['/signup?plan=free', 'https://checkout.dodopayments.com/buy/pdt_0NuYq0LVBozyIhsO4r6Yk?quantity=1&redirect_url=https%3A%2F%2Fmergevet.com%2Fpricing', 'https://checkout.dodopayments.com/buy/pdt_0NuYq7yIDuHTcuCbCBjyn?quantity=2&redirect_url=https%3A%2F%2Fmergevet.com%2Fpricing'])
    expect(new URL(hrefs[1]!).searchParams.get('quantity')).toBe('1')
    expect(new URL(hrefs[2]!).searchParams.get('quantity')).toBe('2')
    expect(routeForPath('/signup')).toEqual({ page: 'signup' })
    expect(routeForPath('/login')).toEqual({ page: 'login' })
    expect(routeForPath('/review')).toEqual({ page: 'review' })
  })

  it('keeps the approved English comparison chart exact', () => {
    expect(PRICING_COMPARISON_ROWS).toHaveLength(15)
    expect(PRICING_COMPARISON_ROWS[0]).toEqual({
      feature: 'Merge Guard — reviews on every PR',
      free: '50/mo',
      pro: '200/mo',
      team: '500 pooled',
    })
    expect(PRICING_COMPARISON_ROWS[4]).toEqual({
      feature: 'Merge Memory — portable repo map for every PR',
      free: '1M tokens',
      pro: '30M tokens',
      team: '120M tokens',
    })
    expect(PRICING_COMPARISON_ROWS[11]).toEqual({
      feature: 'Ghost Route — residential proxy egress',
      free: '—',
      pro: '5GB',
      team: '10GB',
    })
    const joined = JSON.stringify(PRICING_COMPARISON_ROWS)
    for (const feature of [
      'Open PR review, no account',
      'CLI / SDK / MCP / API',
      'GitHub App',
      'Pattern Bank — bug + security patterns',
      'Fast Lane — priority review queue',
      'Deep Audit — full codebase audit',
      'Proof Engine — sandbox-verified PoC proof',
      'Patch prove fail/pass',
      'Report export CVSS / JSON / Markdown',
      'Autonomous Hunter — hunts the whole codebase',
      'Watchtower — continuous watch + CI audit',
      'Dashboard history, triage, API keys',
    ]) {
      expect(joined).toContain(feature)
    }
    expect(joined.toLowerCase()).not.toContain('outcome')
    const pricingSource = readFileSync(new URL('./pricing-page.ts', import.meta.url), 'utf8')
    expect(pricingSource).toContain("['Feature', 'Free', 'Pro $15', 'Team $30/seat']")
    expect(pricingSource).not.toContain('vf-pricing-card')
    expect(pricingSource).not.toContain('vf-pricing-feature-list')
    expect(pricingSource).not.toContain('vf-pricing-included-card')
  })

  it('uses accurate live workspace & billing copy with zero stale mockup wording', () => {
    expect(PRICING_FAQS.length).toBeGreaterThanOrEqual(5)
    const firstAnswer = PRICING_FAQS[0]?.answer ?? ''
    expect(firstAnswer).toContain('$0')
    expect(firstAnswer).toContain('$15')
    expect(firstAnswer).toContain('live Dodo Payments checkout')
    expect(firstAnswer).not.toContain('waitlist')

    const tiersText = JSON.stringify(PRICING_TIERS)
    expect(tiersText.toLowerCase()).not.toContain('mockup')
    expect(tiersText).toContain('Everything in Free, plus:')
    expect(tiersText).toContain('Autonomous Hunter — hunts the whole codebase')
    expect(firstAnswer.toLowerCase()).not.toContain('mockup')
    expect(firstAnswer).toContain('Prices exclude tax')
    expect(firstAnswer).toContain('activation is confirmed after payment')

    const pricingSource = readFileSync(new URL('./pricing-page.ts', import.meta.url), 'utf8')
    expect(pricingSource).not.toContain('no fake checkout')
    expect(pricingSource).not.toContain('no signup wall')
    expect(pricingSource).not.toContain('Early Access')
    expect(pricingSource).not.toContain('13318+')
    expect(pricingSource).not.toContain('4,730')
    expect(pricingSource).toContain('Pattern Bank — bug + security patterns')
    expect(pricingSource).not.toContain('Instant checkout')

    // Explicit Available now billing status on every tier
    expect(PRICING_TIERS[0]?.availabilityNote).toBe(
      'Available now · Free GitHub/Email account, no credit card',
    )
    expect(PRICING_TIERS[1]?.availabilityNote).toBe(
      'Live Dodo Payments checkout · + tax at checkout',
    )
    expect(PRICING_TIERS[2]?.availabilityNote).toBe(
      'Live Dodo Payments checkout · + tax at checkout',
    )
    expect(PRICING_TIERS[1]?.priceNote).toContain('+ tax')
    expect(PRICING_TIERS[2]?.priceNote).toContain('+ tax')
  })

  it('routes paid CTAs to live Dodo checkout for anonymous and authenticated users', () => {
    const proTier = PRICING_TIERS.find((t) => t.id === 'pro')!
    const teamTier = PRICING_TIERS.find((t) => t.id === 'team-self-hosted')!
    const freeTier = PRICING_TIERS.find((t) => t.id === 'free')!

    expect(resolvePricingTierCta(freeTier, false)).toEqual({
      label: 'Sign Up Free →',
      href: '/signup?plan=free',
      external: undefined,
    })
    expect(resolvePricingTierCta(proTier, false)).toEqual({
      label: 'Upgrade to Pro →',
      href: 'https://checkout.dodopayments.com/buy/pdt_0NuYq0LVBozyIhsO4r6Yk?quantity=1&redirect_url=https%3A%2F%2Fmergevet.com%2Fpricing',
      external: true,
    })
    expect(resolvePricingTierCta(teamTier, false)).toEqual({
      label: 'Upgrade to Team →',
      href: 'https://checkout.dodopayments.com/buy/pdt_0NuYq7yIDuHTcuCbCBjyn?quantity=2&redirect_url=https%3A%2F%2Fmergevet.com%2Fpricing',
      external: true,
    })

    expect(resolvePricingTierCta(proTier, true)).toEqual({
      label: 'Upgrade to Pro →',
      href: 'https://checkout.dodopayments.com/buy/pdt_0NuYq0LVBozyIhsO4r6Yk?quantity=1&redirect_url=https%3A%2F%2Fmergevet.com%2Fpricing',
      external: true,
    })
    expect(resolvePricingTierCta(teamTier, true)).toEqual({
      label: 'Upgrade to Team →',
      href: 'https://checkout.dodopayments.com/buy/pdt_0NuYq7yIDuHTcuCbCBjyn?quantity=2&redirect_url=https%3A%2F%2Fmergevet.com%2Fpricing',
      external: true,
    })
  })

  it('keeps the chart a true four-column table on mobile without overflow', () => {
    const css = readFileSync(new URL('./styles/pricing.css', import.meta.url), 'utf8')
    expect(css).toContain('var(--brand-gold)')
    expect(css).not.toContain('232, 139, 72')
    expect(css).toMatch(/\.vf-pricing-hero-grid\s*\{[^}]*display:\s*grid;/s)
    expect(css).toMatch(/\.vf-pricing-table-wrap\s*\{[^}]*overflow:\s*hidden;[^}]*max-width:\s*100%;/s)
    expect(css).toMatch(/\.vf-pricing-table\s*\{[^}]*min-width:\s*0;[^}]*table-layout:\s*fixed;/s)
    expect(css).toMatch(/\.vf-pricing-col-feature\s*\{[^}]*width:\s*40%;/s)
    expect(css).toMatch(/\.vf-pricing-col-tier\s*\{[^}]*width:\s*20%;/s)
    expect(css).toMatch(/@media \(max-width: 720px\)[\s\S]*?\.vf-pricing-table th,[\s\S]*?padding:\s*10px 6px;/s)
    expect(css).not.toContain('.vf-pricing-card')
    expect(css).not.toContain('.vf-pricing-feature-list')
    expect(css).not.toContain('.vf-pricing-included-card')
  })

  it('detaches internal link click listeners when mountPricingPage dispose() is called', () => {
    type Listener = (evt: { defaultPrevented: boolean; preventDefault: () => void; button: number }) => void
    class MiniEl {
      readonly tagName: string
      className = ''
      id = ''
      href = ''
      target = ''
      rel = ''
      type = ''
      open = false
      hidden = false
      textContent = ''
      dataset: Record<string, string> = {}
      style = { setProperty: () => {} }
      attributes = new Map<string, string>()
      children: MiniEl[] = []
      private listeners = new Map<string, Set<Listener>>()
      readonly classList = {
        add: (...names: string[]) => {
          const s = new Set(this.className.split(/\s+/).filter(Boolean))
          names.forEach((n) => s.add(n))
          this.className = Array.from(s).join(' ')
        },
        remove: (...names: string[]) => {
          const s = new Set(this.className.split(/\s+/).filter(Boolean))
          names.forEach((n) => s.delete(n))
          this.className = Array.from(s).join(' ')
        },
        toggle: (name: string, force?: boolean) => {
          const s = new Set(this.className.split(/\s+/).filter(Boolean))
          const next = force !== undefined ? force : !s.has(name)
          if (next) s.add(name)
          else s.delete(name)
          this.className = Array.from(s).join(' ')
          return next
        },
        contains: (name: string) => this.className.split(/\s+/).includes(name),
      }
      constructor(tag: string) {
        this.tagName = tag.toUpperCase()
      }
      setAttribute(name: string, value: string): void {
        this.attributes.set(name, value)
        if (name === 'id') this.id = value
      }
      getAttribute(name: string): string | null {
        return this.attributes.get(name) ?? null
      }
      removeAttribute(name: string): void {
        this.attributes.delete(name)
      }
      append(...nodes: unknown[]): void {
        for (const n of nodes) {
          if (n instanceof MiniEl) this.children.push(n)
        }
      }
      replaceChildren(...nodes: unknown[]): void {
        this.children = []
        this.append(...nodes)
      }
      querySelectorAll(): MiniEl[] {
        return []
      }
      addEventListener(type: string, listener: Listener, opts?: { signal?: AbortSignal }): void {
        if (opts?.signal?.aborted) return
        let set = this.listeners.get(type)
        if (!set) {
          set = new Set()
          this.listeners.set(type, set)
        }
        set.add(listener)
        opts?.signal?.addEventListener('abort', () => set?.delete(listener))
      }
      click(): void {
        const evt = {
          defaultPrevented: false,
          button: 0,
          preventDefault() {
            evt.defaultPrevented = true
          },
        }
        for (const fn of this.listeners.get('click') ?? []) fn(evt)
      }
      findAll(pred: (el: MiniEl) => boolean): MiniEl[] {
        const out: MiniEl[] = []
        const walk = (node: MiniEl): void => {
          if (pred(node)) out.push(node)
          for (const child of node.children) walk(child)
        }
        walk(this)
        return out
      }
    }

    const origDocument = globalThis.document
    const origWindow = globalThis.window
    const root = new MiniEl('div')
    ;(globalThis as unknown as { document: unknown }).document = {
      title: '',
      createElement: (tag: string) => new MiniEl(tag),
      createElementNS: (_ns: string, tag: string) => new MiniEl(tag),
      createTextNode: () => ({}),
    }
    ;(globalThis as unknown as { window: unknown }).window = {
      location: { pathname: '/pricing' },
      sessionStorage: { getItem: () => null, setItem: () => {} },
      matchMedia: () => ({ matches: true, addEventListener: () => {} }),
      addEventListener: () => {},
      removeEventListener: () => {},
    }

    try {
      const navigated: string[] = []
      const dispose = mountPricingPage(root as unknown as HTMLElement, {
        onNavigate: (path) => navigated.push(path),
        probeHealth: false,
      })
      const chart = root.findAll((el) => el.dataset.pricingChart === 'true')[0]!
      expect(chart).toBeDefined()
      const chartText = chart
        .findAll(() => true)
        .map((n) => n.textContent)
        .join(' ')
      expect(chartText).toContain('Feature')
      expect(chartText).toContain('Pro $15')
      expect(chartText).toContain('Team $30/seat')
      expect(chartText).toContain('Merge Memory')
      expect(chartText).toContain('120M tokens')
      expect(chartText).toContain('Ghost Route')
      expect(root.findAll((el) => el.className.includes('vf-pricing-card'))).toHaveLength(0)
      expect(root.findAll((el) => el.className.includes('vf-pricing-feature-list'))).toHaveLength(0)

      const proAvailability = root.findAll((el) => el.dataset.pricingTierAvailability === 'pro')[0]!
      const teamAvailability = root.findAll(
        (el) => el.dataset.pricingTierAvailability === 'team-self-hosted',
      )[0]!
      expect(proAvailability.textContent).toBe('+ tax at checkout')
      expect(teamAvailability.textContent).toBe('+ tax at checkout')

      const reviewCta = root.findAll((el) => el.tagName === 'A' && el.href === '/review')[0]!
      expect(reviewCta).toBeDefined()

      reviewCta.click()
      expect(navigated).toEqual(['/review'])

      dispose()
      reviewCta.click()
      expect(navigated).toEqual(['/review'])

      // Authenticated mount keeps Pro & Team CTAs on live Dodo checkout
      setCachedAuthUser(
        {
          id: 'usr_pricing_1',
          email: 'founder@acme.dev',
          display_name: 'Founder',
          workspace_slug: 'acme',
          plan: 'free',
          created_at: '2026-12-01T00:00:00Z',
        },
        true,
      )
      const authNav: string[] = []
      const disposeAuth = mountPricingPage(root as unknown as HTMLElement, {
        onNavigate: (path) => authNav.push(path),
        probeHealth: false,
      })
      const proCta = root.findAll((el) => el.dataset.pricingTierCta === 'pro')[0]!
      const teamCta = root.findAll((el) => el.dataset.pricingTierCta === 'team-self-hosted')[0]!
      expect(proCta.textContent).toBe('Upgrade to Pro →')
      expect(proCta.href).toBe('https://checkout.dodopayments.com/buy/pdt_0NuYq0LVBozyIhsO4r6Yk?quantity=1&redirect_url=https%3A%2F%2Fmergevet.com%2Fpricing')
      expect(teamCta.textContent).toBe('Upgrade to Team →')
      expect(teamCta.href).toBe('https://checkout.dodopayments.com/buy/pdt_0NuYq7yIDuHTcuCbCBjyn?quantity=2&redirect_url=https%3A%2F%2Fmergevet.com%2Fpricing')

      proCta.click()
      teamCta.click()
      expect(authNav).toEqual([])
      disposeAuth()
    } finally {
      ;(globalThis as unknown as { document: unknown }).document = origDocument
      ;(globalThis as unknown as { window: unknown }).window = origWindow
    }
  })
})
