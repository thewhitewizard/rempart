<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import Icon from './Icon.vue'
defineProps<{ title: string; wide?: boolean }>()
const emit = defineEmits<{ close: [] }>()
const panel = ref<HTMLElement>()
const onKey = (e: KeyboardEvent) => e.key === 'Escape' && emit('close')
let previous: Element | null = null
onMounted(() => {
  previous = document.activeElement
  document.addEventListener('keydown', onKey)
  // Focus the first field; for confirmations, the last footer button (the action).
  const field = panel.value?.querySelector<HTMLElement>('input, select, textarea')
  const buttons = panel.value?.querySelectorAll<HTMLElement>('button')
  ;(field ?? buttons?.[buttons.length - 1])?.focus()
})
onUnmounted(() => {
  document.removeEventListener('keydown', onKey)
  ;(previous as HTMLElement | null)?.focus?.()
})
</script>

<template>
  <Teleport to="body">
    <div class="fixed inset-0 z-40 flex items-center justify-center bg-scrim/40 p-4 backdrop-blur-sm" @mousedown.self="emit('close')">
      <div
        ref="panel"
        role="dialog"
        aria-modal="true"
        :aria-label="title"
        class="w-full rounded-xl border border-line-strong bg-surface shadow-2xl shadow-shadow/10"
        :class="wide ? 'max-w-2xl' : 'max-w-md'"
      >
        <div class="flex items-center justify-between border-b border-line px-5 py-3.5">
          <h2 class="text-[15px] font-semibold">{{ title }}</h2>
          <button class="rounded p-1 text-ink-3 hover:text-ink" aria-label="Close" @click="emit('close')">
            <Icon name="x" />
          </button>
        </div>
        <div class="px-5 py-4"><slot /></div>
        <div v-if="$slots.footer" class="flex justify-end gap-2 border-t border-line px-5 py-3"><slot name="footer" /></div>
      </div>
    </div>
  </Teleport>
</template>
