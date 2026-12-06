<script setup lang="ts">
import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api } from '../lib/api'
import { countryName, num, remaining, scenarioLabel } from '../lib/format'
import { useNow, useResource } from '../lib/ui'
import PageHeader from '../components/PageHeader.vue'
import Segmented from '../components/Segmented.vue'
import IpCell from '../components/IpCell.vue'
import Icon from '../components/Icon.vue'
import UnbanButton from '../components/UnbanButton.vue'
import BanModal from '../components/BanModal.vue'

const router = useRouter()
const { data, error, loading, reload } = useResource(() => api.decisions(), { refreshMs: 20000 })
const now = useNow(1000)
const q = ref('')
const origin = ref('all')
const banning = ref(false)

const live = computed(() => (data.value ?? []).filter((d) => new Date(d.expiresAt).getTime() > now.value))
const isManual = (o: string) => o === 'cscli' || o === 'console' || o === 'rempart'
const filtered = computed(() => {
  const n = q.value.trim().toLowerCase()
  return live.value.filter(
    (d) =>
      (origin.value === 'all' || (origin.value === 'manual') === isManual(d.origin)) &&
      (!n || [d.value, d.scenario, scenarioLabel(d.scenario), d.country, countryName(d.country), d.asName].join(' ').toLowerCase().includes(n)),
  )
})
const manualCount = computed(() => live.value.filter((d) => isManual(d.origin)).length)
const soonest = computed(() => [...live.value].sort((a, b) => a.expiresAt.localeCompare(b.expiresAt))[0])
const origins = computed(() => [
  { value: 'all', label: `All · ${num(live.value.length)}` },
  { value: 'auto', label: `Automatic · ${num(live.value.length - manualCount.value)}` },
  { value: 'manual', label: `Manual · ${num(manualCount.value)}` },
])
</script>

<template>
  <PageHeader title="Decisions" subtitle="Addresses blocked right now by this server (community blocklist not included)" :loading="loading" @refresh="reload">
    <button class="btn bg-crit text-on-crit hover:bg-crit-hover" @click="banning = true"><Icon name="plus" :size="15" />Ban an address</button>
  </PageHeader>

  <section class="mb-4 grid gap-3 sm:grid-cols-3">
    <div class="card p-4">
      <div class="text-xs text-ink-2">Active bans</div>
      <div class="mt-1 text-[26px] font-semibold tabular-nums">{{ data ? num(live.length) : '…' }}</div>
    </div>
    <div class="card p-4">
      <div class="text-xs text-ink-2">Added by hand</div>
      <div class="mt-1 text-[26px] font-semibold tabular-nums">{{ data ? num(manualCount) : '…' }}</div>
    </div>
    <div class="card p-4">
      <div class="text-xs text-ink-2">Next expiry</div>
      <div class="mt-1 flex items-baseline gap-2">
        <span class="text-[26px] font-semibold tabular-nums">{{ soonest ? remaining(soonest.expiresAt, now) : '—' }}</span>
        <span v-if="soonest" class="mono truncate text-ink-3">{{ soonest.value }}</span>
      </div>
    </div>
  </section>

  <div class="mb-4 flex flex-wrap items-center gap-3">
    <label class="relative min-w-[240px] flex-1">
      <span class="sr-only">Search</span>
      <Icon name="search" :size="15" class="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-ink-3" />
      <input v-model="q" class="input !pl-9" placeholder="IP, country, provider, scenario…" spellcheck="false" />
    </label>
    <Segmented v-model="origin" :options="origins" label="Origin" />
  </div>

  <p v-if="error" class="mb-4 rounded-lg border border-crit/30 bg-crit/10 px-4 py-3 text-sm text-crit" role="alert">{{ error }}</p>

  <div class="card overflow-hidden">
    <div class="overflow-x-auto">
      <table class="w-full text-sm">
        <thead class="border-b border-line bg-surface-2/50">
          <tr>
            <th class="th">Address</th>
            <th class="th">Reason</th>
            <th class="th">Origin</th>
            <th class="th">Expires in</th>
            <th class="th text-right"><span class="sr-only">Actions</span></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="d in filtered" :key="d.id" class="border-b border-line/60 last:border-0 hover:bg-surface-2/40">
            <td class="td">
              <div class="flex items-center gap-2">
                <IpCell :ip="d.value" :country="d.country" :as-name="d.asName" />
                <span v-if="d.scope === 'Range'" class="chip !text-warn" title="The Traefik bouncer does not enforce range bans in stream mode">range</span>
              </div>
            </td>
            <td class="td">
              <div class="text-ink">{{ scenarioLabel(d.scenario) }}</div>
              <div class="mono max-w-[280px] truncate !text-[11px] text-ink-3">{{ d.scenario }}</div>
            </td>
            <td class="td">
              <span class="chip" :class="isManual(d.origin) && '!text-violet-700 dark:!text-violet-300'">{{ isManual(d.origin) ? 'manual' : d.origin }}</span>
              <span v-if="d.type !== 'ban'" class="chip ml-1">{{ d.type }}</span>
            </td>
            <td class="td whitespace-nowrap tabular-nums text-ink-2">
              <span class="inline-flex items-center gap-1.5"><Icon name="clock" :size="13" class="text-ink-3" />{{ remaining(d.expiresAt, now) }}</span>
            </td>
            <td class="td">
              <div class="flex justify-end gap-2">
                <button v-if="d.alertId" class="btn btn-ghost !px-2 !py-1 text-xs" @click="router.push({ name: 'alert', params: { id: d.alertId } })">Alert</button>
                <UnbanButton :decision="d" small @done="reload" />
              </div>
            </td>
          </tr>
          <tr v-if="data && !filtered.length">
            <td colspan="5" class="px-4 py-12 text-center text-sm text-ink-3">No matching active ban.</td>
          </tr>
          <template v-if="!data && !error">
            <tr v-for="i in 6" :key="i"><td colspan="5" class="px-4 py-3"><div class="h-8 animate-pulse rounded bg-surface-2" /></td></tr>
          </template>
        </tbody>
      </table>
    </div>
  </div>

  <BanModal v-if="banning" @close="banning = false" @done="reload" />
</template>
