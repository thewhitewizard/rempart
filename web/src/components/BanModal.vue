<script setup lang="ts">
import { computed, ref } from 'vue'
import { api } from '../lib/api'
import { toast } from '../lib/ui'
import Modal from './Modal.vue'
import Icon from './Icon.vue'
import Segmented from './Segmented.vue'

const props = defineProps<{ value?: string; reason?: string }>()
const emit = defineEmits<{ close: []; done: [] }>()

const value = ref(props.value ?? '')
const duration = ref('4h')
const custom = ref('')
const reason = ref(props.reason ?? '')
const busy = ref(false)
const error = ref('')
const durations = [
  { value: '1h', label: '1 h' },
  { value: '4h', label: '4 h' },
  { value: '24h', label: '24 h' },
  { value: '7d', label: '7 d' },
  { value: '30d', label: '30 d' },
  { value: 'custom', label: 'Other' },
]
const isRange = computed(() => value.value.includes('/'))

async function submit() {
  error.value = ''
  busy.value = true
  try {
    await api.addDecision({
      value: value.value.trim(),
      duration: duration.value === 'custom' ? custom.value.trim() : duration.value,
      reason: reason.value.trim(),
      type: 'ban',
    })
    toast(`${value.value.trim()} is banned`)
    emit('done')
    emit('close')
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <Modal title="Ban an address" @close="emit('close')">
    <form id="ban-form" class="space-y-4" @submit.prevent="submit">
      <label class="block">
        <span class="mb-1.5 block text-xs font-medium text-ink-2">IP address or range (CIDR)</span>
        <input v-model="value" class="input font-mono" placeholder="203.0.113.7 or 203.0.113.0/24" required spellcheck="false" autocomplete="off" />
      </label>
      <div v-if="isRange" class="flex gap-2 rounded-lg border border-warn/30 bg-warn/10 px-3 py-2 text-xs text-warn" role="note">
        <Icon name="alert" :size="14" class="mt-px" />
        <span>The Traefik bouncer plugin in stream mode does not enforce range bans. To really block them, ban the addresses one by one.</span>
      </div>
      <div>
        <span class="mb-1.5 block text-xs font-medium text-ink-2">Duration</span>
        <Segmented v-model="duration" :options="durations" label="Duration" />
        <input v-if="duration === 'custom'" v-model="custom" class="input mt-2 font-mono" placeholder="e.g. 90m, 12h, 14d" required />
      </div>
      <label class="block">
        <span class="mb-1.5 block text-xs font-medium text-ink-2">Reason <span class="text-ink-3">(optional)</span></span>
        <input v-model="reason" class="input" maxlength="120" placeholder="e.g. repeated scans" />
      </label>
      <p v-if="error" class="rounded-lg border border-crit/30 bg-crit/10 px-3 py-2 text-sm text-crit" role="alert">{{ error }}</p>
    </form>
    <template #footer>
      <button class="btn btn-ghost" @click="emit('close')">Cancel</button>
      <button class="btn bg-crit text-on-crit hover:bg-crit-hover" form="ban-form" :disabled="busy || !value.trim()">
        <Icon name="ban" :size="15" />{{ busy ? 'Sending…' : 'Ban' }}
      </button>
    </template>
  </Modal>
</template>
