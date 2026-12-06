<script setup lang="ts">
import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, type Alert, type Kind } from '../lib/api'
import { ago, countryName, delta, num, remaining, scenarioLabel, seconds, serviceMeta, windows } from '../lib/format'
import { useNow, useResource } from '../lib/ui'
import PageHeader from '../components/PageHeader.vue'
import Segmented from '../components/Segmented.vue'
import StatTile from '../components/StatTile.vue'
import TimelineChart from '../components/TimelineChart.vue'
import BarList from '../components/BarList.vue'
import KindBadge from '../components/KindBadge.vue'
import WorldMap from '../components/WorldMap.vue'
import ResponsesCard from '../components/ResponsesCard.vue'
import Icon from '../components/Icon.vue'

const router = useRouter()
const win = ref(localStorage.getItem('rempart.window') ?? '24h')
const { data: s, error, loading, reload } = useResource(
  () => {
    localStorage.setItem('rempart.window', win.value)
    return api.stats(win.value)
  },
  { refreshMs: 30000, deps: () => win.value },
)
const now = useNow(30000)
const winLabel = computed(() => windows.find((w) => w.value === win.value)?.label ?? win.value)
const kindColor: Record<Kind, string> = {
  ban: 'var(--color-s-ban)',
  waf: 'var(--color-s-waf)',
  manual: 'var(--color-s-other)',
  info: 'var(--color-ink-3)',
}
// Alert status: ban still active, WAF observation only, or ban over.
function status(a: Alert, t: number) {
  const until = Math.max(0, ...a.decisions.map((d) => new Date(d.expiresAt).getTime() || 0))
  if (until > t) return { label: `${remaining(new Date(until).toISOString(), t)} left`, dot: 'bg-s-ban', title: `Ban active until ${new Date(until).toLocaleString('en-GB')}` }
  if (a.kind === 'waf') return { label: 'Observed', dot: 'bg-s-waf', title: 'WAF in observation mode: nothing blocked' }
  if (a.decisions.length) return { label: 'Ban over', dot: 'bg-ink-3', title: '' }
  return { label: 'No ban', dot: 'bg-ink-3', title: '' }
}
const goAlerts = (q: Record<string, string>) => router.push({ name: 'alerts', query: { window: win.value, ...q } })
</script>

<template>
  <PageHeader title="Overview" :subtitle="`Server activity over the last ${winLabel}`" :loading="loading" @refresh="reload">
    <Segmented v-model="win" :options="windows" label="Period" />
  </PageHeader>

  <p v-if="error" class="mb-4 rounded-lg border border-crit/30 bg-crit/10 px-4 py-3 text-sm text-crit" role="alert">{{ error }}</p>

  <!-- KPIs -->
  <section class="grid grid-cols-2 gap-3 lg:grid-cols-5" aria-label="Key figures">
    <StatTile label="Alerts" icon="alert" :value="s?.alerts ?? null" :delta="s && delta(s.alerts, s.alertsPrev)" :hint="`over ${winLabel}`" accent="var(--color-crit)" />
    <StatTile label="IPs banned right now" icon="ban" :value="s?.activeDecisions ?? null" hint="active local decisions" />
    <StatTile label="WAF detections" icon="waf" :value="s?.waf ?? null" :delta="s && delta(s.waf, s.wafPrev)" hint="observation, nothing blocked" accent="var(--color-s-waf)" />
    <StatTile label="Distinct attackers" icon="target" :value="s?.uniqueIps ?? null" :delta="s && delta(s.uniqueIps, s.uniqueIpsPrev)" :hint="s ? `${num(s.recidivists)} repeat offenders` : ''" accent="var(--color-brand-2)" />
    <StatTile
      label="Time to ban"
      icon="clock"
      :value="s ? s.detection.medianSeconds : null"
      :display="s ? (s.detection.samples ? seconds(s.detection.medianSeconds) : '—') : undefined"
      :hint="s?.detection.samples ? `median · ≈ ${num(s.detection.medianEvents)} requests before ban` : 'no ban in this period'"
      :title="s?.detection.samples ? `Time between the attacker’s first request and the ban, over ${s.detection.samples} bans. 9 out of 10 in less than ${seconds(s.detection.p90Seconds)}.` : undefined"
      accent="var(--color-brand-2)"
      class="col-span-2 lg:col-span-1"
    />
  </section>

  <!-- Timeline + scenarios -->
  <section class="mt-4 grid gap-4 xl:grid-cols-3">
    <div class="card flex flex-col p-5 xl:col-span-2">
      <h2 class="card-title mb-3">Activity</h2>
      <TimelineChart v-if="s" class="flex-1" :buckets="s.timeline" :bucket-seconds="s.bucketSeconds" fill />
      <div v-else class="h-[340px] animate-pulse rounded-lg bg-surface-2" />
    </div>
    <div class="card p-5">
      <h2 class="card-title mb-3">Triggered scenarios</h2>
      <BarList
        :items="s?.topScenarios ?? []"
        :format="(c) => scenarioLabel(c.key)"
        :sub="(c) => c.key"
        color="var(--color-s-ban)"
        @select="(c) => goAlerts({ q: c.key })"
      />
    </div>
  </section>

  <!-- Map -->
  <section class="card mt-4 p-5" aria-label="Attack origins">
    <div class="mb-3 flex items-baseline justify-between gap-3">
      <h2 class="card-title">Attack origins</h2>
      <span class="text-[11px] text-ink-3">{{ s ? `${num(s.countries)} countries · ${winLabel}` : '' }}</span>
    </div>
    <WorldMap v-if="s" :points="s.geo" :home="s.home" :countries="s.topCountries" @select="(c) => goAlerts({ q: c })" />
    <div v-else class="aspect-[18/7] animate-pulse rounded-lg bg-surface-2" />
  </section>

  <!-- What attackers look for, and what the server answered -->
  <section class="mt-4 grid gap-4 md:grid-cols-2 xl:grid-cols-3">
    <div class="card p-5">
      <h2 class="card-title mb-4">Server responses</h2>
      <ResponsesCard v-if="s" :responses="s.responses" :served="s.servedPaths" @select="(p) => goAlerts({ q: p })" />
      <div v-else class="h-40 animate-pulse rounded-lg bg-surface-2" />
    </div>
    <div class="card p-5">
      <h2 class="card-title mb-3">Most probed paths</h2>
      <BarList :items="s?.topPaths ?? []" mono color="var(--color-bar)" empty="No web path in this period" @select="(c) => goAlerts({ q: c.key })" />
    </div>
    <div class="card p-5 md:col-span-2 xl:col-span-1">
      <h2 class="card-title mb-3">Targeted services</h2>
      <BarList
        :items="s?.services ?? []"
        :format="(c) => serviceMeta[c.key]?.long ?? c.key"
        color="var(--color-s-other)"
        @select="(c) => goAlerts({ service: c.key })"
      />
    </div>
  </section>

  <!-- Origins -->
  <section class="mt-4 grid gap-4 md:grid-cols-2">
    <div class="card p-5">
      <h2 class="card-title mb-3">Hosting providers (AS)</h2>
      <BarList :items="s?.topAs ?? []" :format="(c) => c.label || `AS${c.key}`" :sub="(c) => `AS${c.key}`" color="var(--color-bar)" @select="(c) => goAlerts({ q: c.label || c.key })" />
    </div>
    <div class="card p-5">
      <h2 class="card-title mb-3">Targeted sites</h2>
      <BarList :items="s?.topHosts ?? []" mono color="var(--color-bar)" @select="(c) => goAlerts({ q: c.key })" />
    </div>
  </section>

  <!-- Recent + top IPs -->
  <section class="mt-4 grid gap-4 xl:grid-cols-3">
    <div class="card overflow-hidden xl:col-span-2">
      <div class="flex items-center justify-between px-5 pt-5 pb-3">
        <h2 class="card-title">Latest alerts</h2>
        <RouterLink :to="{ name: 'alerts', query: { window: win } }" class="inline-flex items-center gap-1 text-xs font-semibold text-brand hover:underline">View all<Icon name="chevron" :size="13" /></RouterLink>
      </div>
      <ul class="border-t border-line" aria-label="Latest alerts">
        <li v-for="a in s?.recent ?? []" :key="a.id" class="border-b border-line/70 last:border-0">
          <RouterLink
            :to="{ name: 'alert', params: { id: a.id }, query: { window: win } }"
            class="group flex items-center gap-4 px-5 py-3 transition-colors hover:bg-surface-2"
          >
            <span class="w-[3px] self-stretch rounded-full" :style="{ background: kindColor[a.kind] }" aria-hidden="true" />
            <div class="min-w-0 flex-1">
              <div class="flex flex-wrap items-center gap-2">
                <span class="truncate text-sm font-medium text-ink">{{ scenarioLabel(a.scenario) }}</span>
                <KindBadge :kind="a.kind" />
              </div>
              <div class="mt-0.5 truncate text-xs text-ink-3">
                <span class="mono !text-[11.5px] text-ink-2">{{ a.source.ip || a.source.range || '—' }}</span>
                <template v-if="a.source.country"> · {{ countryName(a.source.country) }}</template>
                <template v-if="a.source.asName"> · {{ a.source.asName }}</template>
                · <span :title="new Date(a.createdAt).toLocaleString('en-GB')">{{ ago(a.createdAt, now) }}</span>
              </div>
            </div>
            <span class="hidden shrink-0 items-center gap-1.5 rounded-full border border-line bg-surface-2 px-2.5 py-1 text-[11px] font-medium text-ink-2 sm:inline-flex" :title="status(a, now).title">
              <span class="size-1.5 rounded-full" :class="status(a, now).dot" />{{ status(a, now).label }}
            </span>
            <Icon name="chevron" :size="15" class="shrink-0 text-ink-3 transition-transform group-hover:translate-x-0.5" />
          </RouterLink>
        </li>
      </ul>
    </div>
    <div class="card p-5">
      <h2 class="card-title mb-3">Most active addresses</h2>
      <BarList :items="s?.topIps ?? []" mono :sub="(c) => (c.label ? countryName(c.label) : undefined)" color="var(--color-bar)" @select="(c) => goAlerts({ q: c.key })" />
    </div>
  </section>
</template>
