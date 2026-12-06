<script setup lang="ts">
import type { Kind } from '../lib/api'
import { kindMeta } from '../lib/format'
defineProps<{ kind: Kind }>()
</script>

<template>
  <span class="inline-flex items-center gap-1.5 rounded-md border px-1.5 py-0.5 text-[11px] font-semibold" :class="kindMeta[kind].cls">
    <span class="size-1.5 rounded-full" :class="kindMeta[kind].dot" />
    {{ kindMeta[kind].label }}
  </span>
</template>
