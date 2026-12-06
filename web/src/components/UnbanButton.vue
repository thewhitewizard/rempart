<script setup lang="ts">
import { ref } from 'vue'
import { api, type Decision } from '../lib/api'
import { toast } from '../lib/ui'
import Modal from './Modal.vue'

const props = defineProps<{ decision: Decision; small?: boolean }>()
const emit = defineEmits<{ done: [] }>()
const confirm = ref(false)
const busy = ref(false)

async function unban() {
  busy.value = true
  try {
    await api.deleteDecision(props.decision.id)
    toast(`${props.decision.value} unbanned (effective within 60 s)`)
    confirm.value = false
    emit('done')
  } catch (e) {
    toast(e instanceof Error ? e.message : String(e), 'error')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <button class="btn btn-ghost" :class="small && '!px-2 !py-1 text-xs'" @click.stop="confirm = true">Unban</button>
  <Modal v-if="confirm" title="Unban this address?" @close="confirm = false">
    <p class="text-sm text-ink-2">
      Decision <span class="mono text-ink">#{{ decision.id }}</span> on
      <span class="mono text-ink">{{ decision.value }}</span> will be deleted. The Traefik bouncer may take up to
      60 seconds to let the address through again.
    </p>
    <template #footer>
      <button class="btn btn-ghost" @click="confirm = false">Cancel</button>
      <button class="btn btn-primary" :disabled="busy" @click="unban">{{ busy ? 'Removing…' : 'Unban' }}</button>
    </template>
  </Modal>
</template>
