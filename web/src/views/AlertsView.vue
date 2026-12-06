<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api, type Alert } from '../lib/api'
import { ago, countryName, num, remaining, scenarioLabel, serviceLabel, windows } from '../lib/format'
import { useNow, useResource } from '../lib/ui'
import PageHeader from '../components/PageHeader.vue'
import Segmented from '../components/Segmented.vue'
import KindBadge from '../components/KindBadge.vue'
import IpCell from '../components/IpCell.vue'
import Icon from '../components/Icon.vue'
import AlertDrawer from '../components/AlertDrawer.vue'

const route = useRoute()
const router = useRouter()
const qs = (k: string, d: string) => (typeof route.query[k] === 'string' ? (route.query[k] as string) : d)

const win = ref(qs('window', '7d'))
const q = ref(qs('q', ''))
const kind = ref(qs('kind', 'all'))
const service = ref(qs('service', 'all'))
const page = ref(0)
const pageSize = 50

const { data, error, loading, reload } = useResource(() => api.alerts(win.value), { refreshMs: 30000, deps: () => win.value })
const now = useNow(15000)

watch([win, q, kind, service], () => {
  page.value = 0
  const query: Record<string, string> = { window: win.value }
  if (q.value) query.q = q.value
  if (kind.value !== 'all') query.kind = kind.value
  if (service.value !== 'all') query.service = service.value
  router.replace({ query })
})

const kinds = [
  { value: 'all', label: 'All' },
  { value: 'ban', label: 'Banned' },
  { value: 'waf', label: 'WAF' },
  { value: 'manual', label: 'Manual' },
  { value: 'info', label: 'Info' },
]

function haystack(a: Alert) {
  return [
    a.source.ip, a.source.range, a.source.country, countryName(a.source.country), a.source.asName, a.source.asNumber,
    a.scenario, scenarioLabel(a.scenario), a.message,
    ...(a.targets ?? []).flatMap((t) => [t.host, t.uri, t.rule, t.uri?.split('?')[0]]),
  ].join(' ').toLowerCase()
}
const filtered = computed(() => {
  const needle = q.value.trim().toLowerCase()
  return (data.value ?? []).filter((a) => (kind.value === 'all' || a.kind === kind.value) && (service.value === 'all' || a.service === service.value) && (!needle || haystack(a).includes(needle)))
})
const pages = computed(() => Math.max(1, Math.ceil(filtered.value.length / pageSize)))
const rows = computed(() => filtered.value.slice(page.value * pageSize, (page.value + 1) * pageSize))
const counts = computed(() => {
  const c: Record<string, number> = { all: 0, ban: 0, waf: 0, manual: 0, info: 0 }
  for (const a of data.value ?? []) { c.all++; c[a.kind]++ }
  return c
})
const serviceOptions = computed(() => {
  const c: Record<string, number> = {}
  for (const a of data.value ?? []) if (a.service) c[a.service] = (c[a.service] ?? 0) + 1
  return [{ value: 'all', label: 'All services' }, ...['http', 'appsec', 'ssh', 'other'].filter((k) => c[k] || service.value === k).map((k) => ({ value: k, label: `${serviceLabel(k)} · ${num(c[k] ?? 0)}` }))]
})
const kindOptions = computed(() => kinds.map((k) => ({ ...k, label: `${k.label} ${counts.value[k.value] ? '· ' + num(counts.value[k.value]) : ''}` })))

const openId = computed(() => (route.name === 'alert' ? Number(route.params.id) : null))
const open = (a: Alert) => router.push({ name: 'alert', params: { id: a.id }, query: route.query })
const close = () => router.push({ name: 'alerts', query: route.query })
const activeDecision = (a: Alert) => a.decisions.find((d) => new Date(d.expiresAt).getTime() > now.value)
</script>

<template>
  <PageHeader title="Alerts" subtitle="Everything CrowdSec detected on this server (community blocklist excluded)" :loading="loading" @refresh="reload">
    <Segmented v-model="win" :options="windows" label="Period" />
  </PageHeader>

  <div class="mb-4 flex flex-wrap items-center gap-3">
    <label class="relative min-w-[260px] flex-1">
      <span class="sr-only">Search</span>
      <Icon name="search" :size="15" class="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-ink-3" />
      <input v-model="q" class="input !pl-9" placeholder="IP, country, provider, scenario, site, URL…" spellcheck="false" />
    </label>
    <Segmented v-model="kind" :options="kindOptions" label="Type" />
    <Segmented v-model="service" :options="serviceOptions" label="Targeted service" />
  </div>

  <p v-if="error" class="mb-4 rounded-lg border border-crit/30 bg-crit/10 px-4 py-3 text-sm text-crit" role="alert">{{ error }}</p>

  <div class="card overflow-hidden">
    <div class="overflow-x-auto">
      <table class="w-full text-sm">
        <thead class="border-b border-line bg-surface-2/50">
          <tr>
            <th class="th">When</th>
            <th class="th">Source</th>
            <th class="th">Scenario</th>
            <th class="th">Target</th>
            <th class="th text-right">Events</th>
            <th class="th">Type</th>
            <th class="th">Ban</th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="a in rows"
            :key="a.id"
            tabindex="0"
            class="cursor-pointer border-b border-line/60 last:border-0 hover:bg-surface-2/60 focus:bg-surface-2/60 focus:outline-none"
            :class="openId === a.id && 'bg-surface-2'"
            @click="open(a)"
            @keydown.enter="open(a)"
          >
            <td class="td whitespace-nowrap text-ink-2" :title="new Date(a.createdAt).toLocaleString('en-GB')">{{ ago(a.createdAt, now) }}</td>
            <td class="td"><IpCell :ip="a.source.ip" :country="a.source.country" :as-name="a.source.asName" /></td>
            <td class="td">
              <div class="text-ink">{{ scenarioLabel(a.scenario) }}</div>
              <div class="mono max-w-[260px] truncate !text-[11px] text-ink-3">{{ a.scenario }}</div>
            </td>
            <td class="td">
              <template v-if="a.targets?.length">
                <div class="mono max-w-[240px] truncate text-ink-2">{{ a.targets[0].host }}</div>
                <div class="mono max-w-[240px] truncate !text-[11px] text-ink-3" :title="a.targets[0].uri">
                  {{ a.targets[0].method }} {{ a.targets[0].uri }}<template v-if="a.targets.length > 1"> +{{ a.targets.length - 1 }}</template>
                </div>
              </template>
              <span v-else class="text-ink-3">—</span>
            </td>
            <td class="td text-right tabular-nums text-ink-2">{{ a.eventsCount }}</td>
            <td class="td"><KindBadge :kind="a.kind" /></td>
            <td class="td whitespace-nowrap">
              <span v-if="activeDecision(a)" class="inline-flex items-center gap-1.5 text-xs text-crit">
                <Icon name="clock" :size="13" />{{ remaining(activeDecision(a)!.expiresAt, now) }}
              </span>
              <span v-else-if="a.decisions.length" class="text-xs text-ink-3">expired</span>
              <span v-else class="text-xs text-ink-3">—</span>
            </td>
          </tr>
          <tr v-if="data && !rows.length">
            <td colspan="7" class="px-4 py-12 text-center text-sm text-ink-3">No matching alert.</td>
          </tr>
          <template v-if="!data && !error">
            <tr v-for="i in 8" :key="i"><td colspan="7" class="px-4 py-3"><div class="h-8 animate-pulse rounded bg-surface-2" /></td></tr>
          </template>
        </tbody>
      </table>
    </div>
    <div v-if="data" class="flex items-center justify-between border-t border-line px-4 py-3 text-xs text-ink-3">
      <span>{{ num(filtered.length) }} alert{{ filtered.length === 1 ? '' : 's' }}</span>
      <div v-if="pages > 1" class="flex items-center gap-2">
        <button class="btn btn-ghost !px-2 !py-1 text-xs" :disabled="page === 0" @click="page--">Previous</button>
        <span class="tabular-nums">{{ page + 1 }} / {{ pages }}</span>
        <button class="btn btn-ghost !px-2 !py-1 text-xs" :disabled="page >= pages - 1" @click="page++">Next</button>
      </div>
    </div>
  </div>

  <AlertDrawer v-if="openId" :id="openId" @close="close" @changed="reload" />
</template>
