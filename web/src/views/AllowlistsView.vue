<script setup lang="ts">
import { api } from '../lib/api'
import { dateTime } from '../lib/format'
import { copy, useResource } from '../lib/ui'
import PageHeader from '../components/PageHeader.vue'
import Icon from '../components/Icon.vue'

const { data, error, loading, reload } = useResource(() => api.allowlists())
</script>

<template>
  <PageHeader title="Allowlists" subtitle="Addresses CrowdSec never bans" :loading="loading" @refresh="reload" />

  <div class="mb-4 flex items-start gap-3 rounded-xl border border-line bg-surface px-4 py-3 text-sm text-ink-2" role="note">
    <Icon name="info" :size="17" class="mt-0.5 text-brand-2" />
    <p>
      Read only. To change them: <code class="mono rounded bg-surface-3 px-1.5 py-0.5 text-ink">cscli allowlists add &lt;list&gt; &lt;ip&gt;</code>.
      If another tool such as fail2ban also bans addresses, keep its allowlist in step.
      Allowlisted addresses bypass the WAF: to test it, use another connection (a mobile network, for example).
    </p>
  </div>

  <p v-if="error" class="mb-4 rounded-lg border border-crit/30 bg-crit/10 px-4 py-3 text-sm text-crit" role="alert">
    {{ error }}<br /><span class="text-ink-3">Allowlists require CrowdSec 1.6.8 or later.</span>
  </p>

  <div class="space-y-4">
    <section v-for="l in data ?? []" :key="l.name" class="card overflow-hidden">
      <div class="flex flex-wrap items-baseline justify-between gap-2 px-5 pt-5 pb-3">
        <div>
          <h2 class="mono !text-[15px] font-semibold text-ink">{{ l.name }}</h2>
          <p v-if="l.description" class="mt-0.5 text-sm text-ink-3">{{ l.description }}</p>
        </div>
        <span class="text-xs text-ink-3">Updated {{ dateTime(l.updatedAt) }}</span>
      </div>
      <table class="w-full text-sm">
        <thead class="border-y border-line bg-surface-2/50">
          <tr><th class="th">Address</th><th class="th">Description</th><th class="th">Added</th><th class="th">Expires</th></tr>
        </thead>
        <tbody>
          <tr v-for="it in l.items" :key="it.value" class="border-b border-line/60 last:border-0">
            <td class="td">
              <button class="mono flex items-center gap-1.5 text-ink hover:text-brand" @click="copy(it.value)">{{ it.value }}<Icon name="copy" :size="12" class="text-ink-3" /></button>
            </td>
            <td class="td text-ink-2">{{ it.description || '—' }}</td>
            <td class="td text-ink-3">{{ dateTime(it.createdAt) }}</td>
            <td class="td text-ink-3">{{ it.expiration ? dateTime(it.expiration) : 'never' }}</td>
          </tr>
          <tr v-if="!l.items.length"><td colspan="4" class="px-4 py-8 text-center text-ink-3">Empty list</td></tr>
        </tbody>
      </table>
    </section>
    <p v-if="data && !data.length" class="card px-5 py-12 text-center text-sm text-ink-3">No allowlist.</p>
  </div>
</template>
