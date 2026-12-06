<script setup lang="ts">
import Icon from './Icon.vue'
import { num } from '../lib/format'
defineProps<{
  label: string
  value: number | null
  display?: string
  icon: string
  accent?: string
  hint?: string
  delta?: { pct: number; up: boolean } | null
}>()
</script>

<template>
  <div class="card relative overflow-hidden p-4">
    <div class="flex items-center justify-between">
      <span class="text-xs font-medium text-ink-2">{{ label }}</span>
      <span class="flex size-7 items-center justify-center rounded-lg bg-surface-3" :style="{ color: accent ?? 'var(--color-brand)' }">
        <Icon :name="icon" :size="15" />
      </span>
    </div>
    <div class="mt-3 text-[28px] leading-none font-semibold tracking-tight tabular-nums">
      <span v-if="value === null" class="inline-block h-7 w-16 animate-pulse rounded bg-surface-3" />
      <template v-else>{{ display ?? num(value) }}</template>
    </div>
    <div class="mt-2 flex items-center gap-2 text-[11px] text-ink-3">
      <span
        v-if="delta"
        class="inline-flex shrink-0 items-center gap-1 font-semibold whitespace-nowrap"
        :class="delta.pct === 0 ? 'text-ink-3' : delta.up ? 'text-crit' : 'text-ok'"
        title="Compared with the previous period"
      >
        <Icon :name="delta.up ? 'trendUp' : 'trendDown'" :size="13" />
        <span class="sr-only">{{ delta.up ? 'up' : 'down' }}</span>{{ delta.up ? '+' : '−' }}{{ delta.pct }}%
      </span>
      <span v-if="hint">{{ hint }}</span>
    </div>
  </div>
</template>
