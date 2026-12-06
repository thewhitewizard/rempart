<script setup lang="ts">
import { computed } from 'vue'
import type { Count } from '../lib/api'
import { num } from '../lib/format'

// Single-series ranked bars: one hue, the title names the series (no legend needed).
const props = defineProps<{
  items: Count[]
  color?: string
  mono?: boolean
  format?: (c: Count) => string
  sub?: (c: Count) => string | undefined
  empty?: string
}>()
const emit = defineEmits<{ select: [c: Count] }>()
const max = computed(() => Math.max(1, ...props.items.map((i) => i.count)))
</script>

<template>
  <ul v-if="items.length" class="space-y-0.5">
    <li v-for="it in items" :key="it.key">
      <button
        class="group w-full rounded-md px-2 py-1.5 text-left hover:bg-surface-2"
        :title="`${format ? format(it) : it.key} : ${num(it.count)}`"
        @click="emit('select', it)"
      >
        <span class="flex items-baseline gap-2">
          <span class="min-w-0 truncate text-[13px] text-ink" :class="mono && 'mono'">{{ format ? format(it) : it.key }}</span>
          <span v-if="sub?.(it)" class="min-w-0 flex-1 truncate text-[11px] text-ink-3">{{ sub(it) }}</span>
          <span v-else class="flex-1" />
          <span class="text-[13px] font-semibold tabular-nums text-ink">{{ num(it.count) }}</span>
        </span>
        <span class="mt-1.5 block h-1.5 overflow-hidden rounded-full bg-track">
          <span
            class="block h-full rounded-full transition-opacity group-hover:opacity-80"
            :style="{ width: `${Math.max(2, (it.count / max) * 100)}%`, background: color ?? 'var(--color-s-ban)' }"
          />
        </span>
      </button>
    </li>
  </ul>
  <p v-else class="px-2 py-6 text-center text-sm text-ink-3">{{ empty ?? 'Nothing in this period' }}</p>
</template>
