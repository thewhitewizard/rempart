<script setup lang="ts">
import { copy } from '../lib/ui'
import { countryName } from '../lib/format'
import Icon from './Icon.vue'
defineProps<{ ip: string; country?: string; asName?: string; compact?: boolean }>()
</script>

<template>
  <div class="group flex min-w-0 items-center gap-2">
    <span
      v-if="country"
      class="w-7 shrink-0 rounded bg-surface-3 py-px text-center font-mono text-[10px] font-semibold text-ink-2"
      :title="countryName(country)"
    >{{ country }}</span>
    <div class="min-w-0">
      <div class="flex items-center gap-1">
        <span class="mono truncate text-ink">{{ ip }}</span>
        <button
          class="rounded p-0.5 text-ink-3 opacity-0 transition group-hover:opacity-100 hover:text-ink focus:opacity-100"
          :aria-label="`Copy ${ip}`"
          @click.stop="copy(ip)"
        >
          <Icon name="copy" :size="12" />
        </button>
      </div>
      <div v-if="!compact && asName" class="truncate text-[11px] text-ink-3">{{ asName }}</div>
    </div>
  </div>
</template>
