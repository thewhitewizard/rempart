<script setup lang="ts">
import Icon from './Icon.vue'
defineProps<{ title: string; subtitle?: string; loading?: boolean }>()
const emit = defineEmits<{ refresh: [] }>()
</script>

<template>
  <header class="mb-6 flex flex-wrap items-end justify-between gap-4">
    <div>
      <h1 class="text-[22px] font-semibold tracking-tight">{{ title }}</h1>
      <p v-if="subtitle" class="mt-1 text-sm text-ink-3">{{ subtitle }}</p>
    </div>
    <div class="flex flex-wrap items-center gap-2">
      <slot />
      <button class="btn btn-ghost !px-2" title="Refresh" aria-label="Refresh" @click="emit('refresh')">
        <Icon name="refresh" :size="15" :class="loading && 'animate-spin'" />
      </button>
    </div>
  </header>
</template>
