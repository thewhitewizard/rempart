<script setup lang="ts">
import { toasts } from '../lib/ui'
import Icon from './Icon.vue'
</script>

<template>
  <div class="pointer-events-none fixed right-4 bottom-4 z-50 flex w-80 flex-col gap-2" aria-live="polite">
    <TransitionGroup
      enter-from-class="translate-y-2 opacity-0"
      enter-active-class="transition duration-200"
      leave-to-class="opacity-0"
      leave-active-class="transition duration-200"
    >
      <div
        v-for="t in toasts"
        :key="t.id"
        class="pointer-events-auto flex items-start gap-2.5 rounded-lg border bg-surface-2 px-3 py-2.5 text-sm shadow-xl shadow-shadow/10"
        :class="t.kind === 'error' ? 'border-crit/40' : 'border-line-strong'"
        role="status"
      >
        <span :class="t.kind === 'error' ? 'text-crit' : 'text-ok'" class="mt-0.5">
          <Icon :name="t.kind === 'error' ? 'alert' : 'check'" :size="15" />
        </span>
        <span class="text-ink">{{ t.text }}</span>
      </div>
    </TransitionGroup>
  </div>
</template>
