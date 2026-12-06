import type { Kind } from './api'

const regionNames = new Intl.DisplayNames(['en'], { type: 'region' })
const nf = new Intl.NumberFormat('en-US')
const rtf = new Intl.RelativeTimeFormat('en', { numeric: 'auto', style: 'short' })

export const num = (n: number) => nf.format(n)

export function countryName(code?: string): string {
  if (!code) return 'Unknown'
  try {
    return regionNames.of(code.toUpperCase()) ?? code
  } catch {
    return code
  }
}

export function ago(iso: string, now = Date.now()): string {
  const s = Math.round((new Date(iso).getTime() - now) / 1000)
  const a = Math.abs(s)
  if (a < 45) return 'just now'
  if (a < 3600) return rtf.format(Math.round(s / 60), 'minute')
  if (a < 86400) return rtf.format(Math.round(s / 3600), 'hour')
  return rtf.format(Math.round(s / 86400), 'day')
}

export function dateTime(iso: string): string {
  return new Date(iso).toLocaleString('en-GB', {
    day: '2-digit',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  })
}

export function remaining(iso: string, now = Date.now()): string {
  let s = Math.max(0, Math.round((new Date(iso).getTime() - now) / 1000))
  const d = Math.floor(s / 86400)
  s -= d * 86400
  const h = Math.floor(s / 3600)
  s -= h * 3600
  const m = Math.floor(s / 60)
  s -= m * 60
  if (d > 0) return `${d} d ${h} h`
  if (h > 0) return `${h} h ${String(m).padStart(2, '0')} min`
  if (m > 0) return `${m} min ${String(s).padStart(2, '0')} s`
  return `${s} s`
}

/** "crowdsecurity/http-sensitive-files" -> { author: "crowdsecurity", name: "http-sensitive-files" } */
export function splitScenario(s: string): { author: string; name: string } {
  const i = s.indexOf('/')
  return i < 0 ? { author: '', name: s } : { author: s.slice(0, i), name: s.slice(i + 1) }
}

const scenarioLabels: Record<string, string> = {
  'http-probing': 'HTTP probing',
  'http-sensitive-files': 'Sensitive files',
  'ssh-bf': 'SSH brute force',
  'ssh-slow-bf': 'Slow SSH brute force',
  'http-crawl-non_statics': 'Aggressive crawling',
  'http-bad-user-agent': 'Malicious user agent',
  'http-wordpress-scan': 'WordPress scan',
  'waf-observation': 'WAF (observation)',
  'appsec-vpatch': 'WAF · virtual patch',
  'CVE-2017-9841': 'PHPUnit RCE',
  'http-cve-2021-41773': 'Apache path traversal',
  'http-technology-probing': 'Technology probing',
  'http-admin-interface-probing': 'Admin interface probing',
  'http-backdoors-attempts': 'Backdoor probing',
  'http-generic-bf': 'HTTP brute force',
  'http-xss-probing': 'XSS probing',
  'http-sqli-probing': 'SQL injection probing',
  'http-path-traversal-probing': 'Path traversal probing',
  'http-open-proxy': 'Open proxy probing',
  'http-wordpress_user-enum': 'WordPress user enumeration',
  'http-wordpress_wpconfig': 'wp-config access',
  'CVE-2019-18935': 'Telerik UI RCE',
  'CVE-2022-26134': 'Confluence RCE',
  'CVE-2023-22515': 'Confluence admin creation',
  'http-cve-2021-42013': 'Apache path traversal',
  'fortinet-cve-2018-13379': 'Fortinet file read',
}

export function scenarioLabel(s: string): string {
  const { name } = splitScenario(s)
  return scenarioLabels[name] ?? name
}

export const kindMeta: Record<Kind, { label: string; cls: string; dot: string }> = {
  ban: { label: 'Banned', cls: 'text-teal-800 border-teal-600/25 bg-teal-50 dark:text-teal-300 dark:border-teal-500/30 dark:bg-teal-500/10', dot: 'bg-s-ban' },
  waf: { label: 'WAF', cls: 'text-amber-800 border-amber-600/25 bg-amber-50 dark:text-amber-300 dark:border-amber-500/30 dark:bg-amber-500/10', dot: 'bg-s-waf' },
  manual: { label: 'Manual', cls: 'text-violet-700 border-violet-500/25 bg-violet-50 dark:text-violet-300 dark:border-violet-500/30 dark:bg-violet-500/10', dot: 'bg-s-other' },
  info: { label: 'Info', cls: 'text-slate-600 border-slate-400/30 bg-slate-100 dark:text-slate-300 dark:border-slate-500/30 dark:bg-slate-500/10', dot: 'bg-ink-3' },
}

export function delta(cur: number, prev: number): { pct: number; up: boolean } | null {
  if (!prev) return null
  const pct = Math.round(((cur - prev) / prev) * 100)
  return { pct: Math.abs(pct), up: pct >= 0 }
}

export const windows = [
  { value: '1h', label: '1 h' },
  { value: '24h', label: '24 h' },
  { value: '7d', label: '7 d' },
  { value: '30d', label: '30 d' },
]

export const serviceMeta: Record<string, { label: string; long: string }> = {
  http: { label: 'Web', long: 'Web (Traefik logs)' },
  appsec: { label: 'WAF', long: 'WAF (AppSec)' },
  ssh: { label: 'SSH', long: 'SSH' },
  other: { label: 'Other', long: 'Other' },
}
export const serviceLabel = (s?: string) => (s ? (serviceMeta[s]?.label ?? s) : '—')

/** Short readable duration: "38 s", "4 min 10 s", "1 h 20 min". */
export function seconds(sec: number): string {
  const s = Math.round(sec)
  if (s < 60) return `${s} s`
  if (s < 3600) {
    const m = Math.floor(s / 60)
    const r = s % 60
    return r && m < 10 ? `${m} min ${r} s` : `${m} min`
  }
  const h = Math.floor(s / 3600)
  const m = Math.round((s % 3600) / 60)
  return m ? `${h} h ${m} min` : `${h} h`
}

/** Class of an HTTP status code, same as the server (stats/insights.go). */
export function statusClass(code: string): 'served' | 'redirect' | 'blocked' | 'notFound' | 'error' {
  if (code === '401' || code === '403' || code === '429') return 'blocked'
  if (code === '404' || code === '410') return 'notFound'
  if (code.startsWith('2')) return 'served'
  if (code.startsWith('3')) return 'redirect'
  return 'error'
}
export const responseMeta = {
  blocked: { label: 'Blocked', hint: '401, 403, 429', color: 'var(--color-s-ban)' },
  notFound: { label: 'Not found', hint: '404, 410', color: 'var(--color-bar)' },
  redirect: { label: 'Redirected', hint: '3xx', color: 'var(--color-s-other)' },
  served: { label: 'Served', hint: '2xx: to check', color: 'var(--color-s-waf)' },
  error: { label: 'Errors', hint: '5xx and others', color: 'var(--color-ink-3)' },
} as const
