import { reactive } from 'vue'

export type Kind = 'ban' | 'waf' | 'manual' | 'info'

export interface SourceInfo {
  ip: string
  range?: string
  scope: string
  value: string
  country?: string
  asName?: string
  asNumber?: string
  latitude?: number
  longitude?: number
}

export interface Target {
  host?: string
  uri?: string
  method?: string
  rule?: string
  status?: string
}

export interface Decision {
  id: number
  alertId?: number
  origin: string
  type: string
  scope: string
  value: string
  scenario: string
  duration: string
  expiresAt: string
  simulated: boolean
  country?: string
  asName?: string
}

export interface Alert {
  id: number
  kind: Kind
  createdAt: string
  startAt: string
  stopAt: string
  scenario: string
  scenarioVersion?: string
  message: string
  eventsCount: number
  simulated: boolean
  machineId?: string
  source: SourceInfo
  targets?: Target[]
  service?: Service
  statuses?: Record<string, number>
  decisions: Decision[]
  events?: { timestamp: string; meta: Record<string, string> }[]
}

export interface Count {
  key: string
  label?: string
  count: number
}

export interface Bucket {
  t: string
  bans: number
  waf: number
  others: number
}

export interface Stats {
  window: string
  generatedAt: string
  alerts: number
  alertsPrev: number
  bans: number
  waf: number
  wafPrev: number
  manual: number
  uniqueIps: number
  uniqueIpsPrev: number
  countries: number
  activeDecisions: number
  recidivists: number
  timeline: Bucket[]
  bucketSeconds: number
  topScenarios: Count[]
  topCountries: Count[]
  topAs: Count[]
  topIps: Count[]
  topHosts: Count[]
  topWafRules: Count[]
  recent: Alert[]
  geo: GeoPoint[]
  services: Count[]
  responses: Responses
  topPaths: Count[]
  servedPaths: Count[]
  detection: { samples: number; medianSeconds: number; p90Seconds: number; medianEvents: number }
  home: [number, number]
}

export type Service = 'http' | 'appsec' | 'ssh' | 'other'

export interface Responses {
  served: number
  redirect: number
  blocked: number
  notFound: number
  error: number
}

export interface GeoPoint {
  lat: number
  lon: number
  count: number
  ips: number
  country?: string
  as?: string
}

export interface Allowlist {
  name: string
  description?: string
  createdAt: string
  updatedAt: string
  items: { value: string; description?: string; expiration?: string; createdAt: string }[]
}

export interface Health {
  source: 'lapi' | 'mock'
  lapi: 'ok' | 'error'
  error?: string
  time: string
}

export class ApiError extends Error {
  status: number
  body: Record<string, unknown>
  constructor(status: number, body: Record<string, unknown>) {
    super(typeof body.error === 'string' ? body.error : `Error ${status}`)
    this.status = status
    this.body = body
  }
}

export const session = reactive({ user: '' as string, checked: false })

async function request<T>(method: string, url: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (method !== 'GET') headers['X-Rempart'] = '1'
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  const res = await fetch(url, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: 'same-origin',
  })
  if (res.status === 204) return undefined as T
  const data = await res.json().catch(() => ({}))
  if (!res.ok) {
    if (res.status === 401 && !url.startsWith('/api/auth/')) {
      session.user = ''
      window.dispatchEvent(new CustomEvent('rempart:logout'))
    }
    throw new ApiError(res.status, data)
  }
  return data as T
}

export const api = {
  me: () => request<{ user: string; totp: boolean }>('GET', '/api/auth/me'),
  login: (user: string, password: string, code?: string) =>
    request<{ user: string }>('POST', '/api/auth/login', { user, password, code }),
  logout: () => request<void>('POST', '/api/auth/logout'),
  health: () => request<Health>('GET', '/api/health'),
  stats: (window: string) => request<Stats>('GET', `/api/stats?window=${encodeURIComponent(window)}`),
  alerts: (window: string) => request<Alert[]>('GET', `/api/alerts?window=${encodeURIComponent(window)}`),
  alert: (id: number) => request<Alert>('GET', `/api/alerts/${id}`),
  decisions: () => request<Decision[]>('GET', '/api/decisions'),
  addDecision: (d: { value: string; duration: string; reason: string; type: string }) =>
    request<void>('POST', '/api/decisions', d),
  deleteDecision: (id: number) => request<void>('DELETE', `/api/decisions/${id}`),
  allowlists: () => request<Allowlist[]>('GET', '/api/allowlists'),
}
