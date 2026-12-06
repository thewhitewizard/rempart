<script setup lang="ts">
defineProps<{ options: { value: string; label: string }[]; label: string }>()
const model = defineModel<string>({ required: true })
</script>

<template>
  <div class="inline-flex rounded-lg border border-line-strong bg-surface p-0.5" role="radiogroup" :aria-label="label">
    <button
      v-for="o in options"
      :key="o.value"
      role="radio"
      :aria-checked="model === o.value"
      class="rounded-md px-2.5 py-1 text-xs font-medium transition-colors"
      :class="model === o.value ? 'bg-surface-3 text-ink shadow-sm' : 'text-ink-3 hover:text-ink-2'"
      @click="model = o.value"
    >
      {{ o.label }}
    </button>
  </div>
</template>
