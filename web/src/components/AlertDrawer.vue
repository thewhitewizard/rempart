<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { api, type Alert } from '../lib/api'
import { countryName, dateTime, remaining, responseMeta, scenarioLabel, serviceMeta, statusClass } from '../lib/format'
import { copy, useNow } from '../lib/ui'
import Icon from './Icon.vue'
import KindBadge from './KindBadge.vue'
import UnbanButton from './UnbanButton.vue'
import BanModal from './BanModal.vue'

const props = defineProps<{ id: number }>()
const emit = defineEmits<{ close: []; changed: [] }>()
const alert = ref<Alert | null>(null)
const error = ref('')
const banning = ref(false)
const now = useNow(1000)

async function load() {
  error.value = ''
  try {
    alert.value = await api.alert(props.id)
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}
watch(() => props.id, () => { alert.value = null; load() }, { immediate: true })

const activeDecisions = computed(() => (alert.value?.decisions ?? []).filter((d) => new Date(d.expiresAt).getTime() > now.value))
const metaKeys = computed(() => {
  const skip = new Set(['source_ip', 'IsInEU', 'SourceRange', 'ASNOrg', 'ASNNumber', 'IsoCode'])
  const keys = new Set<string>()
  for (const e of alert.value?.events ?? []) for (const k of Object.keys(e.meta)) if (!skip.has(k) && e.meta[k]) keys.add(k)
  const order = ['service', 'log_type', 'target_fqdn', 'target_host', 'http_verb', 'method', 'http_path', 'target_uri', 'http_status', 'rule_name', 'target_user', 'http_user_agent']
  return [...keys].sort((a, b) => (order.indexOf(a) + 1 || 99) - (order.indexOf(b) + 1 || 99))
})
// HTTP status codes returned to the attacker, most frequent first.
const statuses = computed(() =>
  Object.entries(alert.value?.statuses ?? {})
    .map(([code, n]) => ({ code, n, cls: responseMeta[statusClass(code)] }))
    .sort((a, b) => b.n - a.n),
)
const duration = computed(() => {
  if (!alert.value) return ''
  const s = Math.round((new Date(alert.value.stopAt).getTime() - new Date(alert.value.startAt).getTime()) / 1000)
  return s < 60 ? `${s} s` : s < 3600 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`
})

// Escape closes the drawer only when no modal is open on top of it.
const onKey = (e: KeyboardEvent) => e.key === 'Escape' && document.querySelectorAll('[role=dialog]').length === 1 && emit('close')
onMounted(() => document.addEventListener('keydown', onKey))
onUnmounted(() => document.removeEventListener('keydown', onKey))
const changed = () => { load(); emit('changed') }
</script>

<template>
  <Teleport to="body">
    <div class="fixed inset-0 z-30 bg-scrim/40 backdrop-blur-[2px]" @click="emit('close')" />
    <aside class="fixed inset-y-0 right-0 z-30 flex w-full max-w-2xl flex-col border-l border-line-strong bg-surface shadow-2xl shadow-shadow/10" role="dialog" aria-modal="true" :aria-label="`Alert ${id}`">
      <header class="flex items-start justify-between gap-4 border-b border-line px-6 py-4">
        <div class="min-w-0">
          <div class="flex items-center gap-2 text-xs text-ink-3">
            <span class="mono">Alert #{{ id }}</span>
            <KindBadge v-if="alert" :kind="alert.kind" />
            <span v-if="alert?.service" class="chip">{{ serviceMeta[alert.service]?.long ?? alert.service }}</span>
            <span v-if="alert?.simulated" class="chip !text-warn">simulation</span>
          </div>
          <h2 class="mt-1 truncate text-lg font-semibold">{{ alert ? scenarioLabel(alert.scenario) : 'Loading…' }}</h2>
          <p v-if="alert" class="mono truncate text-ink-3">{{ alert.scenario }}<template v-if="alert.scenarioVersion"> · v{{ alert.scenarioVersion }}</template></p>
        </div>
        <button class="rounded p-1.5 text-ink-3 hover:bg-surface-2 hover:text-ink" aria-label="Fermer" @click="emit('close')"><Icon name="x" :size="18" /></button>
      </header>

      <div class="flex-1 space-y-5 overflow-y-auto px-6 py-5">
        <p v-if="error" class="rounded-lg border border-crit/30 bg-crit/10 px-3 py-2 text-sm text-crit">{{ error }}</p>
        <template v-if="alert">
          <!-- Source -->
          <section class="grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-line bg-line sm:grid-cols-3">
            <div class="col-span-2 bg-surface-2 p-3 sm:col-span-1">
              <div class="text-[11px] text-ink-3">Address</div>
              <button class="mono mt-0.5 flex items-center gap-1.5 text-[14px] text-ink hover:text-brand" @click="copy(alert.source.ip)">
                {{ alert.source.ip }}<Icon name="copy" :size="12" />
              </button>
              <div v-if="alert.source.range" class="mono text-[11px] text-ink-3">{{ alert.source.range }}</div>
            </div>
            <div class="bg-surface-2 p-3">
              <div class="text-[11px] text-ink-3">Country</div>
              <div class="mt-0.5 text-sm">{{ countryName(alert.source.country) }}</div>
            </div>
            <div class="bg-surface-2 p-3">
              <div class="text-[11px] text-ink-3">Provider</div>
              <div class="mt-0.5 truncate text-sm" :title="alert.source.asName">{{ alert.source.asName || '—' }}</div>
              <div v-if="alert.source.asNumber" class="mono text-[11px] text-ink-3">AS{{ alert.source.asNumber }}</div>
            </div>
            <div class="bg-surface-2 p-3">
              <div class="text-[11px] text-ink-3">Detected</div>
              <div class="mt-0.5 text-sm">{{ dateTime(alert.createdAt) }}</div>
            </div>
            <div class="bg-surface-2 p-3">
              <div class="text-[11px] text-ink-3">{{ alert.kind === 'ban' ? 'Before the ban' : 'Events' }}</div>
              <div class="mt-0.5 text-sm tabular-nums" :title="alert.kind === 'ban' ? 'Time between the first and last request of the scenario that triggered the ban' : undefined">
                {{ alert.eventsCount }} requests in {{ duration }}
              </div>
            </div>
            <div class="bg-surface-2 p-3">
              <div class="text-[11px] text-ink-3">Machine</div>
              <div class="mono mt-0.5 truncate">{{ alert.machineId || '—' }}</div>
            </div>
          </section>

          <section v-if="statuses.length">
            <h3 class="card-title mb-2">Server responses</h3>
            <div class="flex flex-wrap gap-2">
              <span v-for="st in statuses" :key="st.code" class="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface-2 px-2.5 py-1 text-xs" :title="st.cls.label">
                <span class="size-2 rounded-sm" :style="{ background: st.cls.color }" />
                <span class="mono font-semibold text-ink">{{ st.code }}</span>
                <span class="text-ink-3">× {{ st.n }}</span>
                <span class="text-ink-2">{{ st.cls.label.toLowerCase() }}</span>
              </span>
            </div>
            <p v-if="statuses.some((st) => st.code.startsWith('2'))" class="mt-2 text-[11px] text-ink-3">
              A 200 is not necessarily a leak: a single-page application returns its home page for any unknown path.
            </p>
          </section>

          <p class="rounded-lg bg-surface-2 px-3 py-2 font-mono text-[12px] leading-relaxed break-all text-ink-2">{{ alert.message }}</p>

          <!-- Decisions -->
          <section>
            <div class="mb-2 flex items-center justify-between">
              <h3 class="card-title">Decisions</h3>
              <button v-if="!activeDecisions.length" class="btn btn-danger !py-1 text-xs" @click="banning = true">
                <Icon name="ban" :size="13" />Ban this address
              </button>
            </div>
            <div v-if="alert.decisions.length" class="divide-y divide-line rounded-xl border border-line">
              <div v-for="d in alert.decisions" :key="d.id" class="flex items-center gap-3 px-4 py-3">
                <Icon name="ban" :size="16" :class="new Date(d.expiresAt).getTime() > now ? 'text-crit' : 'text-ink-3'" />
                <div class="min-w-0 flex-1 text-sm">
                  <div><span class="font-medium">{{ d.type }}</span> <span class="mono text-ink-2">{{ d.value }}</span> <span class="text-ink-3">· {{ d.origin }}</span></div>
                  <div class="text-xs text-ink-3">
                    <template v-if="new Date(d.expiresAt).getTime() > now">expires in <span class="tabular-nums text-ink-2">{{ remaining(d.expiresAt, now) }}</span></template>
                    <template v-else>expired</template>
                  </div>
                </div>
                <UnbanButton v-if="new Date(d.expiresAt).getTime() > now" :decision="d" small @done="changed" />
              </div>
            </div>
            <p v-else class="text-sm text-ink-3">No decision linked to this alert (nothing blocked, or decision deleted).</p>
          </section>

          <!-- Targets -->
          <section v-if="alert.targets?.length">
            <h3 class="card-title mb-2">Targets</h3>
            <ul class="space-y-1">
              <li v-for="(t, i) in alert.targets" :key="i" class="flex flex-wrap items-center gap-2 rounded-lg bg-surface-2 px-3 py-2 text-[12.5px]">
                <span v-if="t.method" class="chip mono">{{ t.method }}</span>
                <span class="mono text-ink-2">{{ t.host }}</span>
                <span class="mono break-all text-ink">{{ t.uri }}</span>
                <span v-if="t.status" class="chip mono ml-auto">{{ t.status }}</span>
                <span v-if="t.rule" class="chip mono ml-auto !text-amber-800 dark:!text-amber-300">{{ t.rule }}</span>
              </li>
            </ul>
          </section>

          <!-- Events -->
          <section v-if="alert.events?.length">
            <h3 class="card-title mb-2">Events <span class="font-normal text-ink-3">({{ alert.events.length }} of {{ alert.eventsCount }})</span></h3>
            <div class="overflow-x-auto rounded-xl border border-line">
              <table class="w-full text-[12px]">
                <thead class="bg-surface-2">
                  <tr>
                    <th class="th">Time</th>
                    <th v-for="k in metaKeys" :key="k" class="th whitespace-nowrap normal-case">{{ k }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="(e, i) in alert.events" :key="i" class="border-t border-line/60">
                    <td class="px-3 py-1.5 whitespace-nowrap text-ink-3 tabular-nums">{{ new Date(e.timestamp).toLocaleTimeString('en-GB') }}</td>
                    <td v-for="k in metaKeys" :key="k" class="mono max-w-[280px] truncate px-3 py-1.5 text-ink-2" :title="e.meta[k]">{{ e.meta[k] ?? '' }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>
        </template>
        <div v-else-if="!error" class="space-y-3">
          <div v-for="i in 4" :key="i" class="h-16 animate-pulse rounded-xl bg-surface-2" />
        </div>
      </div>
    </aside>
    <BanModal v-if="banning && alert" :value="alert.source.ip" :reason="`after alert #${alert.id}`" @close="banning = false" @done="changed" />
  </Teleport>
</template>
