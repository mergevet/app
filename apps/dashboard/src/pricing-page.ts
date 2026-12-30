import { getCachedAuthUser } from './auth-client'
import { observeReveals } from './motion'
import { createPublicFooter, createPublicHeader } from './public-chrome'
import { DODO_LIVE_CHECKOUT_URLS, PAID_PLAN_ACTIVATION_NOTE } from './site-config'

export type PricingTier = Readonly<{
  id: string
  kicker: string
  name: string
  price: string
  priceNote: string
  availabilityNote: string
  badge: string
  highlighted?: boolean
  summary: string
  bullets: readonly string[]
  ctaLabel: string
  ctaHref: string
  ctaExternal?: boolean
  secondaryCtaLabel?: string
  secondaryCtaHref?: string
}>

export type PricingComparisonRow = Readonly<{
  feature: string
  free: string
  pro: string
  team: string
}>

export type PricingFaqItem = Readonly<{
  question: string
  answer: string
}>

export const PRICING_TIERS: readonly PricingTier[] = [
  {
    id: 'free',
    kicker: 'FREE ACCOUNT · PUBLIC REPOS',
    name: 'Free',
    price: '$0',
    priceNote: '50 reviews / month · Free account',
    availabilityNote: 'Available now · Free GitHub/Email account, no credit card',
    badge: 'Available now',
    summary:
      'Review public GitHub pull requests, verify citations against real diffs, and run browser-local security scans.',
    bullets: [
      'Merge Guard — reviews on every PR, 50/month',
      'One free PR scan without an account at /review',
      'Free account: 50 reviews / month with authenticated codebase audit + PoC proof',
      'CLI / SDK / MCP / API',
      'GitHub App for public repositories',
      'Pattern Bank — basic bug + security patterns',
      'Merge Memory — portable repo map for every PR. Up to 1M tokens.',
      'Dashboard history, triage & API keys',
    ],
    ctaLabel: 'Sign Up Free →',
    ctaHref: '/signup?plan=free',
    secondaryCtaLabel: 'Open Workspace',
    secondaryCtaHref: '/workspace',
  },
  {
    id: 'pro',
    kicker: 'PRIVATE REPOS · MANAGED STACK',
    name: 'Pro',
    price: '$15',
    priceNote: '200 reviews / month · + tax',
    availabilityNote: 'Live Dodo Payments checkout · + tax at checkout',
    badge: 'Most Popular',
    highlighted: true,
    summary:
      'Automatic GitHub App reviews on private repositories with managed LLM inference, sandbox-verified finding triage, and team Bug Bank memory.',
    bullets: [
      'Everything in Free, plus:',
      'Merge Guard — 200 reviews/month on private repositories',
      'Fast Lane — priority review queue',
      'Deep Audit — full codebase audit, authenticated',
      'Proof Engine — sandbox-verified PoC proof, patch prove fail/pass',
      'Pattern Bank — full bug + security patterns',
      'Merge Memory — portable repo map for every PR. Up to 30M tokens.',
      'Ghost Route — residential proxy egress for audit recon, 5GB',
      'Report export — CVSS / JSON / Markdown',
    ],
    ctaLabel: 'Upgrade to Pro →',
    ctaHref: DODO_LIVE_CHECKOUT_URLS.pro,
    ctaExternal: true,
    secondaryCtaLabel: 'View usage & API keys →',
    secondaryCtaHref: '/settings/billing',
  },
  {
    id: 'team-self-hosted',
    kicker: 'DEDICATED CLOUD OR SELF-HOSTED',
    name: 'Team',
    price: '$30',
    priceNote: 'per seat / month + tax · 2-seat minimum',
    availabilityNote: 'Live Dodo Payments checkout · + tax at checkout',
    badge: 'Pooled credits',
    summary:
      'Dedicated VPS/cluster deployment or self-hosted Docker stack (Go + Rust + Python + E2B) with your own model keys and custom limits.',
    bullets: [
      'Everything in Pro, plus:',
      'Merge Guard — 500 reviews/seat/month pooled',
      'GitHub App for private multi-repo',
      'Autonomous Hunter — hunts the whole codebase',
      'Watchtower — continuous watch + CI audit',
      'Ghost Route — residential proxy egress for audit recon, 10GB',
      'Merge Memory — portable repo map for every PR. Up to 120M tokens.',
    ],
    ctaLabel: 'Upgrade to Team →',
    ctaHref: DODO_LIVE_CHECKOUT_URLS.team,
    ctaExternal: true,
    secondaryCtaLabel: 'Read Self-Hosting Guide',
    secondaryCtaHref: '/docs#configuration',
  },
] as const

export const PRICING_COMPARISON_ROWS: readonly PricingComparisonRow[] = [
  { feature: 'Merge Guard — reviews on every PR', free: '50/mo', pro: '200/mo', team: '500 pooled' },
  { feature: 'Open PR review, no account', free: '✓', pro: '✓', team: '✓' },
  { feature: 'CLI / SDK / MCP / API', free: '✓', pro: '✓', team: '✓' },
  { feature: 'GitHub App', free: 'Public repos', pro: 'Private repos', team: 'Private multi-repo' },
  {
    feature: 'Merge Memory — portable repo map for every PR',
    free: '1M tokens',
    pro: '30M tokens',
    team: '120M tokens',
  },
  { feature: 'Pattern Bank — bug + security patterns', free: 'Basic', pro: 'Full', team: 'Full' },
  { feature: 'Fast Lane — priority review queue', free: '—', pro: '✓', team: '✓' },
  { feature: 'Deep Audit — full codebase audit', free: '—', pro: '✓', team: '✓' },
  { feature: 'Proof Engine — sandbox-verified PoC proof', free: '—', pro: '✓', team: '✓' },
  { feature: 'Patch prove fail/pass', free: '—', pro: '✓', team: '✓' },
  { feature: 'Report export CVSS / JSON / Markdown', free: '—', pro: '✓', team: '✓' },
  { feature: 'Ghost Route — residential proxy egress', free: '—', pro: '5GB', team: '10GB' },
  { feature: 'Autonomous Hunter — hunts the whole codebase', free: '—', pro: '—', team: '✓' },
  { feature: 'Watchtower — continuous watch + CI audit', free: '—', pro: '—', team: '✓' },
  { feature: 'Dashboard history, triage, API keys', free: '✓', pro: '✓', team: '✓' },
] as const

export const PRICING_FAQS: readonly PricingFaqItem[] = [
  {
    question: 'Is MergeVet really free? Is there a paid plan or billing today?',
    answer:
      'Your one free PR scan at /review needs no account — it covers the PR review, the pull request\'s codebase audit and sandbox PoC proof for that scan; after that a free account ($0, zero credit card required) includes 50 reviews/month. Pro ($15/mo, 200 reviews/month) and Team ($30/seat/mo, 2-seat minimum, 500 reviews/seat pooled) are available through live Dodo Payments checkout. Prices exclude tax, which is added at checkout with the final total shown before payment; activation is confirmed after payment.',
  },
  {
    question: 'How do accounts, API keys, and checkout work?',
    answer:
      '/review allows one free PR scan per visitor (IP and device) with no account: the PR review, a codebase audit derived from that pull request, and sandbox PoC proof for its audit findings, all scoped to that scan and rate-limited. After that, review routes (/review, /verify, /secure, /workspace) and account routes (/dashboard, /triage, /settings, /analytics, /automations, attack-surface and supply-chain views) require a free GitHub or email account (no credit card) so review capacity cannot be abused and your workspace stays isolated. Full codebase audit, dedupe, and outcome recording are authenticated API operations on every plan. Once signed in, you can mint Personal API Keys (vf_live_...) in /settings/billing for CLI, SDK, and CI automation, or upgrade to Pro or Team through live Dodo Payments checkout (+ tax at checkout; activation is confirmed after payment).',
  },
  {
    question: 'What counts toward the 30 requests/hour/IP review limit?',
    answer:
      'Submissions to POST /v1/open/reviews, POST /v1/open/coding/turns, and POST /v1/open/coding/run share the 30 requests/hour/IP sliding window. Polling job status via GET endpoints does not consume quota, and client-side OSV.dev + static runtime security scans use zero MergeVet server quota.',
  },
  {
    question: 'How can I review private repositories?',
    answer:
      'You have two real options today: install the MergeVet GitHub App on specific private repositories (private PR comments omit public review links and skip comparator recording), or self-host the MergeVet stack on your own infrastructure with your own model keys.',
  },
  {
    question: 'What happens if a pull request exceeds the single-call character cap?',
    answer:
      'Inputs above 200,000 characters per file or 400,000 characters total are automatically split into up to 20 chunks of at most 400,000 characters each (with 20-line leading overlap), up to 50 files and 2,000,000 total characters. Any truncation or failed chunk is reported explicitly in the coverage object.',
  },
  {
    question: 'Does MergeVet execute submitted code safely?',
    answer:
      'Code review itself is strictly static and never executes your code. Sandbox-verified triage is explicit: a codebase audit finding is proven with a bounded PoC harness inside a fresh per-run E2B cloud sandbox with allow_internet_access=False, a 10-second timeout, 64 KiB retained per stream, and immediate teardown. Unproven findings are labeled unproven, never faked.',
  },
] as const

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  text?: string,
  className?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag)
  if (text !== undefined) node.textContent = text
  if (className) node.className = className
  return node
}

function attachInternalLink(
  link: HTMLAnchorElement,
  href: string,
  onNavigate: ((path: string) => void) | undefined,
  signal: AbortSignal,
): void {
  link.href = href
  if (!onNavigate) return
  link.addEventListener(
    'click',
    (event) => {
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return
      event.preventDefault()
      onNavigate(href)
    },
    { signal },
  )
}

export function resolvePricingTierCta(
  tier: PricingTier,
  isAuthenticated: boolean,
): Readonly<{ label: string; href: string; external?: boolean }> {
  if (isAuthenticated) {
    if (tier.id === 'pro') {
      return { label: 'Upgrade to Pro →', href: DODO_LIVE_CHECKOUT_URLS.pro, external: true }
    }
    if (tier.id === 'team-self-hosted') {
      return { label: 'Upgrade to Team →', href: DODO_LIVE_CHECKOUT_URLS.team, external: true }
    }
    if (tier.id === 'free') {
      return { label: 'Manage Free Plan →', href: '/settings/billing' }
    }
  }
  return {
    label: tier.ctaLabel,
    href: tier.ctaHref,
    external: tier.ctaExternal,
  }
}

export type MountPricingOptions = Readonly<{
  onNavigate?: (path: string) => void
  fetchImpl?: typeof fetch
  probeHealth?: boolean
}>

export function createPricingComparisonChart(
  signal: AbortSignal,
  onNavigate?: (path: string) => void,
): HTMLElement {
  const tableWrap = el('div', undefined, 'vf-pricing-table-wrap')
  tableWrap.dataset.pricingChart = 'true'
  const table = el('table', undefined, 'vf-pricing-table')
  table.setAttribute('aria-label', 'MergeVet plan comparison')
  const colgroup = el('colgroup')
  for (const className of [
    'vf-pricing-col-feature',
    'vf-pricing-col-tier',
    'vf-pricing-col-tier is-pro',
    'vf-pricing-col-tier',
  ]) {
    colgroup.append(el('col', undefined, className))
  }
  table.append(colgroup)

  const thead = el('thead')
  const headRow = el('tr')
  for (const col of ['Feature', 'Free', 'Pro $15', 'Team $30/seat']) {
    const th = el('th', col)
    th.setAttribute('scope', 'col')
    headRow.append(th)
  }
  thead.append(headRow)
  table.append(thead)

  const tbody = el('tbody')
  for (const row of PRICING_COMPARISON_ROWS) {
    const tr = el('tr')
    const featureCell = el('th', undefined, 'vf-pricing-td-cap')
    featureCell.setAttribute('scope', 'row')
    const [featureName, ...featureDetail] = row.feature.split(' — ')
    featureCell.append(el('strong', featureName))
    if (featureDetail.length > 0) {
      featureCell.append(el('span', ` — ${featureDetail.join(' — ')}`))
    }
    tr.append(featureCell)
    for (const value of [row.free, row.pro, row.team]) {
      const cell = el(
        'td',
        value,
        value === '✓' ? 'vf-pricing-check' : value === '—' ? 'vf-pricing-empty' : undefined,
      )
      tr.append(cell)
    }
    tbody.append(tr)
  }
  table.append(tbody)

  const isAuthenticated = getCachedAuthUser() !== null
  const tfoot = el('tfoot')
  const ctaRow = el('tr')
  const ctaLabel = el('th', 'Choose your plan', 'vf-pricing-td-cap vf-pricing-cta-label')
  ctaLabel.setAttribute('scope', 'row')
  ctaRow.append(ctaLabel)
  for (const tier of PRICING_TIERS) {
    const cell = el('td', undefined, 'vf-pricing-chart-cta')
    const resolvedCta = resolvePricingTierCta(tier, isAuthenticated)
    const primary = el(
      'a',
      resolvedCta.label,
      `vf-landing-btn ${tier.highlighted ? 'vf-landing-btn-primary' : 'vf-landing-btn-secondary'}`,
    )
    primary.dataset.pricingTierCta = tier.id
    if (resolvedCta.external) {
      primary.href = resolvedCta.href
      primary.target = '_blank'
      primary.rel = 'noopener noreferrer'
    } else {
      attachInternalLink(primary, resolvedCta.href, onNavigate, signal)
    }
    const availabilityEl = el(
      'p',
      tier.id === 'free' ? 'No credit card' : '+ tax at checkout',
      'vf-pricing-cta-sublabel',
    )
    availabilityEl.dataset.pricingTierAvailability = tier.id
    cell.append(primary, availabilityEl)
    ctaRow.append(cell)
  }
  tfoot.append(ctaRow)
  table.append(tfoot)
  tableWrap.append(table)
  return tableWrap
}

export function mountPricingPage(
  root: HTMLElement,
  options: MountPricingOptions = {},
): () => void {
  document.title = 'Pricing & Limits — MergeVet'

  const controller = new AbortController()
  const { signal } = controller

  const wrapper = el('div', undefined, 'vf-landing-root vf-pricing-root')
  const header = createPublicHeader({
    activePath: '/pricing',
    signal,
    onNavigate: options.onNavigate,
  })

  const main = el('main', undefined, 'vf-landing-main vf-pricing-main')

  // 1. Pricing Hero (Balanced 2-Column Desktop Grid)
  const hero = el('section', undefined, 'vf-pricing-hero')
  const heroContainer = el('div', undefined, 'vf-landing-container')
  const heroGrid = el('div', undefined, 'vf-pricing-hero-grid')
  const heroInner = el('div', undefined, 'vf-pricing-hero-inner')
  heroInner.append(
    el('p', 'PRICING & ACCESS', 'vf-landing-eyebrow'),
    el('h1', 'Transparent access. Real limits.'),
    el(
      'p',
      'Free ($0) includes 50 reviews/month. Pro ($15/mo + tax, 200 reviews/month) and Team ($30/seat/mo + tax, 500 reviews/seat pooled) are available through live Dodo Payments checkout.',
      'vf-landing-lead',
    ),
  )

  const billingBanner = el('div', undefined, 'vf-pricing-status-banner')
  billingBanner.setAttribute('role', 'note')
  billingBanner.append(
    el('span', 'BILLING STATUS', 'vf-pricing-status-badge'),
    el(
      'p',
      'Free is available now with a GitHub or email account and no credit card. Paid plans check out live through Dodo Payments; tax is added at checkout. ' +
        PAID_PLAN_ACTIVATION_NOTE,
    ),
  )
  heroInner.append(billingBanner)

  heroGrid.append(heroInner)
  heroContainer.append(heroGrid)
  hero.append(heroContainer)

  // 2. Approved comparison chart — one table, no checklist cards.
  const chartSection = el('section', undefined, 'vf-pricing-section vf-pricing-chart-section')
  const chartContainer = el('div', undefined, 'vf-landing-container')
  const chartHead = el('div', undefined, 'vf-landing-section-head')
  chartHead.dataset.reveal = ''
  chartHead.append(
    el('p', '01 / COMPARISON', 'vf-landing-eyebrow'),
    el('h2', 'Compare plans'),
  )

  const tableWrap = createPricingComparisonChart(signal, options.onNavigate)
  chartContainer.append(chartHead, tableWrap)
  chartSection.append(chartContainer)

  // 3. Pricing FAQ
  const faqSection = el('section', undefined, 'vf-pricing-section vf-pricing-section-border')
  const faqContainer = el('div', undefined, 'vf-landing-container')
  const faqHead = el('div', undefined, 'vf-landing-section-head')
  faqHead.dataset.reveal = ''
  faqHead.append(
    el('p', '02 / COMMON QUESTIONS', 'vf-landing-eyebrow'),
    el('h2', 'Pricing & limits FAQ'),
    el('p', 'Straight answers about rate limits, private repositories, billing status, and sandbox isolation.'),
  )

  const faqGrid = el('div', undefined, 'vf-faq-grid')
  PRICING_FAQS.forEach((item, index) => {
    const details = el('details', undefined, 'vf-faq-item')
    if (index < 2) details.open = true
    details.append(el('summary', item.question), el('p', item.answer, 'vf-faq-answer'))
    faqGrid.append(details)
  })
  faqContainer.append(faqHead, faqGrid)
  faqSection.append(faqContainer)

  // 4. Final CTA Band
  const ctaSection = el('section', undefined, 'vf-pricing-section vf-pricing-section-border')
  const ctaContainer = el('div', undefined, 'vf-landing-container')
  const ctaBand = el('div', undefined, 'vf-pricing-cta-band')
  ctaBand.dataset.reveal = ''
  const ctaCopy = el('div', undefined, 'vf-pricing-cta-copy')
  ctaCopy.append(
    el('p', 'READY TO VERIFY', 'vf-landing-eyebrow'),
    el('h2', 'Run a citation-verified review in under a minute'),
    el(
      'p',
      'Create a free account, or upgrade to Pro or Team for private repositories.',
    ),
  )
  const ctaActions = el('div', undefined, 'vf-pricing-cta-actions')
  const startReview = el('a', 'Start a PR review', 'vf-landing-btn vf-landing-btn-primary')
  attachInternalLink(startReview, '/review', options.onNavigate, signal)
  const readDocs = el('a', 'Read documentation', 'vf-landing-btn vf-landing-btn-secondary')
  attachInternalLink(readDocs, '/docs', options.onNavigate, signal)
  ctaActions.append(startReview, readDocs)
  ctaBand.append(ctaCopy, ctaActions)
  ctaContainer.append(ctaBand)
  ctaSection.append(ctaContainer)

  main.append(hero, chartSection, faqSection, ctaSection)

  const footer = createPublicFooter({
    signal,
    onNavigate: options.onNavigate,
    fetchImpl: options.fetchImpl,
    probeHealth: options.probeHealth,
  })

  wrapper.append(header, main, footer)
  root.replaceChildren(wrapper)
  observeReveals(wrapper, signal)

  return () => {
    controller.abort()
  }
}
