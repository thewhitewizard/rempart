<script setup lang="ts">
import { computed } from 'vue'
import type { Count, Responses } from '../lib/api'
import { num, responseMeta } from '../lib/format'
import Icon from './Icon.vue'

// What the server answered to the attackers' requests: did the attack get through?
const props = defineProps<{ responses: Responses; served: Count[] }>()
const emit = defineEmits<{ select: [path: string] }>()

const order = ['blocked', 'notFound', 'redirect', 'served', 'error'] as const
const total = computed(() => order.reduce((s, k) => s + props.responses[k], 0))
const rows = computed(() =>
  order
    .map((k) => ({ key: k, ...responseMeta[k], n: props.responses[k], pct: total.value ? (props.responses[k] / total.value) * 100 : 0 }))
    .filter((r) => r.n > 0),
)
const pct = (p: number) => (p > 0 && p < 1 ? '<1' : Math.round(p).toString())
</script>

<template>
  <div v-if="total">
    <!-- stacked bar, segments 2 px apart -->
    <div class="flex h-3 gap-[2px] overflow-hidden rounded-full" role="img" :aria-label="rows.map((r) => `${r.label} ${pct(r.pct)}%`).join(', ')">
      <span v-for="r in rows" :key="r.key" class="h-full first:rounded-l-full last:rounded-r-full" :style="{ width: `${Math.max(r.pct, 1.5)}%`, background: r.color }" :title="`${r.label}: ${num(r.n)}`" />
    </div>
    <ul class="mt-4 space-y-1.5 text-[13px]">
      <li v-for="r in rows" :key="r.key" class="flex items-center gap-2.5">
        <span class="size-2.5 shrink-0 rounded-sm" :style="{ background: r.color }" />
        <span class="text-ink">{{ r.label }}</span>
        <span class="text-[11px] text-ink-3">{{ r.hint }}</span>
        <span class="ml-auto font-semibold tabular-nums text-ink">{{ num(r.n) }}</span>
        <span class="w-11 text-right text-xs tabular-nums text-ink-3">{{ pct(r.pct) }}%</span>
      </li>
    </ul>

    <div v-if="served.length" class="mt-5 border-t border-line pt-4">
      <div class="mb-1 flex items-center gap-1.5 text-xs font-semibold text-ink-2">
        <Icon name="eye" :size="14" class="text-s-waf" />Served paths (200): to check
      </div>
      <p class="mb-2 text-[11px] leading-snug text-ink-3">
        On a single-page application, a 200 is often the home page served by default, not a leak.
        Check that the file really exists.
      </p>
      <ul>
        <li v-for="p in served.slice(0, 5)" :key="p.key">
          <button class="flex w-full items-center gap-2 rounded-md px-1.5 py-1 text-left hover:bg-surface-2" @click="emit('select', p.key)">
            <span class="mono min-w-0 flex-1 truncate !text-[12px] text-ink">{{ p.key }}</span>
            <span class="text-xs font-semibold tabular-nums text-ink-2">{{ num(p.count) }}</span>
          </button>
        </li>
      </ul>
    </div>
  </div>
  <p v-else class="px-2 py-6 text-center text-sm text-ink-3">No web request in this period</p>
</template>
