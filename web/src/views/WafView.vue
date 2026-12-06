<script setup lang="ts">
import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, type Count } from '../lib/api'
import { ago, num, windows } from '../lib/format'
import { useNow, useResource } from '../lib/ui'
import PageHeader from '../components/PageHeader.vue'
import Segmented from '../components/Segmented.vue'
import StatTile from '../components/StatTile.vue'
import BarList from '../components/BarList.vue'
import Icon from '../components/Icon.vue'

const router = useRouter()
const win = ref('7d')
const host = ref('')
const { data, error, loading, reload } = useResource(() => api.alerts(win.value), { refreshMs: 30000, deps: () => win.value })
const now = useNow(30000)

const waf = computed(() => (data.value ?? []).filter((a) => a.kind === 'waf'))
const observation = computed(() => waf.value.some((a) => a.scenario === 'local/waf-observation'))
const scoped = computed(() => (host.value ? waf.value.filter((a) => a.targets?.some((t) => t.host === host.value)) : waf.value))

function countBy(f: (t: { host?: string; rule?: string }) => string | undefined, list = waf.value): Count[] {
  const m = new Map<string, number>()
  for (const a of list) for (const t of a.targets ?? []) { const k = f(t); if (k) m.set(k, (m.get(k) ?? 0) + 1) }
  return [...m].map(([key, count]) => ({ key, count })).sort((a, b) => b.count - a.count).slice(0, 10)
}
const byHost = computed(() => countBy((t) => t.host))
const byRule = computed(() => countBy((t) => t.rule, scoped.value))
const ips = computed(() => new Set(scoped.value.map((a) => a.source.ip)).size)

// Signatures: same host + rule + method + path (query stripped). Generic rules (sqli, xss…)
// are the usual source of false positives; vpatch rules target known exploit paths.
interface Sig { key: string; host: string; rule: string; method: string; path: string; hits: number; ips: Set<string>; last: string; firstId: number; suspect: boolean }
const signatures = computed(() => {
  const m = new Map<string, Sig>()
  for (const a of scoped.value) {
    for (const t of a.targets ?? []) {
      const path = (t.uri ?? '').split('?')[0]
      const key = [t.host, t.rule, t.method, path].join('|')
      let s = m.get(key)
      if (!s) {
        s = { key, host: t.host ?? '', rule: t.rule ?? '', method: t.method ?? '', path, hits: 0, ips: new Set(), last: a.createdAt, firstId: a.id, suspect: /generic-/.test(t.rule ?? '') || (t.method !== 'GET' && t.method !== 'HEAD' && !/vpatch-CVE/.test(t.rule ?? '')) }
        m.set(key, s)
      }
      s.hits++
      s.ips.add(a.source.ip)
      if (a.createdAt > s.last) { s.last = a.createdAt; s.firstId = a.id }
    }
  }
  return [...m.values()].sort((a, b) => Number(b.suspect) - Number(a.suspect) || b.hits - a.hits)
})
const suspects = computed(() => signatures.value.filter((s) => s.suspect).length)
const shortRule = (r: string) => r.replace(/^crowdsecurity\//, '')
</script>

<template>
  <PageHeader title="WAF" subtitle="CrowdSec web application firewall (AppSec) in front of Traefik" :loading="loading" @refresh="reload">
    <Segmented v-model="win" :options="windows" label="Period" />
  </PageHeader>

  <div
    v-if="data"
    class="mb-4 flex items-start gap-3 rounded-xl border px-4 py-3"
    :class="observation ? 'border-warn/30 bg-warn/[0.07]' : 'border-ok/30 bg-ok/[0.07]'"
    role="note"
  >
    <span :class="observation ? 'text-warn' : 'text-ok'" class="mt-0.5"><Icon :name="observation ? 'eye' : 'waf'" :size="18" /></span>
    <div class="text-sm">
      <div class="font-semibold" :class="observation ? 'text-warn' : 'text-ok'">{{ observation ? 'Observation mode: nothing is blocked' : 'Blocking mode' }}</div>
      <p class="mt-0.5 text-ink-2">
        <template v-if="observation">Rules are evaluated out of band: each detection creates an alert without a decision. Use the table below to spot false positives before switching to blocking.</template>
        <template v-else>WAF detections return an immediate 403, then a ban after 2 different rules within 60 s.</template>
      </p>
    </div>
  </div>

  <p v-if="error" class="mb-4 rounded-lg border border-crit/30 bg-crit/10 px-4 py-3 text-sm text-crit" role="alert">{{ error }}</p>

  <section class="grid grid-cols-2 gap-3 lg:grid-cols-4">
    <StatTile label="Detections" icon="waf" :value="data ? scoped.length : null" accent="var(--color-s-waf)" :hint="host || 'all sites'" />
    <StatTile label="Distinct addresses" icon="target" :value="data ? ips : null" accent="var(--color-brand-2)" />
    <StatTile label="Signatures" icon="search" :value="data ? signatures.length : null" hint="site + rule + path" accent="var(--color-brand-2)" />
    <StatTile label="To review" icon="alert" :value="data ? suspects : null" hint="possible false positives" accent="var(--color-warn)" />
  </section>

  <section class="mt-4 grid gap-4 lg:grid-cols-2">
    <div class="card p-5">
      <div class="mb-3 flex items-center justify-between">
        <h2 class="card-title">By site</h2>
        <button v-if="host" class="text-xs text-brand hover:underline" @click="host = ''">All sites</button>
      </div>
      <BarList :items="byHost" mono color="var(--color-s-waf)" empty="No detection" @select="(c) => (host = host === c.key ? '' : c.key)" />
    </div>
    <div class="card p-5">
      <h2 class="card-title mb-3">By rule <span v-if="host" class="font-normal text-ink-3">· {{ host }}</span></h2>
      <BarList :items="byRule" mono :format="(c) => shortRule(c.key)" color="var(--color-s-waf)" empty="No detection" />
    </div>
  </section>

  <section class="card mt-4 overflow-hidden">
    <div class="flex flex-wrap items-baseline justify-between gap-2 px-5 pt-5 pb-3">
      <h2 class="card-title">Detected signatures</h2>
      <p class="text-xs text-ink-3">Generic rules (SQLi, XSS…) and writes (PUT, POST) to your applications are marked “to review”.</p>
    </div>
    <div class="overflow-x-auto">
      <table class="w-full text-sm">
        <thead class="border-y border-line bg-surface-2/50">
          <tr><th class="th">Status</th><th class="th">Site</th><th class="th">Request</th><th class="th">Rule</th><th class="th text-right">Detections</th><th class="th text-right">IPs</th><th class="th">Last</th></tr>
        </thead>
        <tbody>
          <tr
            v-for="s in signatures.slice(0, 100)"
            :key="s.key"
            class="cursor-pointer border-b border-line/60 last:border-0 hover:bg-surface-2/60"
            @click="router.push({ name: 'alert', params: { id: s.firstId }, query: { window: win, kind: 'waf' } })"
          >
            <td class="td whitespace-nowrap">
              <span v-if="s.suspect" class="inline-flex items-center gap-1 text-xs font-medium text-warn"><Icon name="alert" :size="13" />To review</span>
              <span v-else class="inline-flex items-center gap-1 text-xs text-ink-3"><Icon name="check" :size="13" />Known scan</span>
            </td>
            <td class="td mono text-ink-2">{{ s.host }}</td>
            <td class="td"><span class="chip mono mr-1.5">{{ s.method }}</span><span class="mono break-all text-ink">{{ s.path }}</span></td>
            <td class="td mono !text-[11.5px] text-amber-800 dark:text-amber-300">{{ shortRule(s.rule) }}</td>
            <td class="td text-right tabular-nums">{{ num(s.hits) }}</td>
            <td class="td text-right tabular-nums text-ink-2">{{ s.ips.size }}</td>
            <td class="td whitespace-nowrap text-ink-3">{{ ago(s.last, now) }}</td>
          </tr>
          <tr v-if="data && !signatures.length"><td colspan="7" class="px-4 py-12 text-center text-sm text-ink-3">No WAF detection in this period.</td></tr>
        </tbody>
      </table>
    </div>
  </section>
</template>
