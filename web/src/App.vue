<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api, session, type Health, type Stats } from './lib/api'
import { theme, toggleTheme } from './lib/theme'
import { num } from './lib/format'
import Icon from './components/Icon.vue'
import Toasts from './components/Toasts.vue'
import logo from './assets/logo-mark.svg'

const route = useRoute()
const router = useRouter()
const isPublic = computed(() => route.meta.public === true)
const navOpen = ref(false)

type Counter = { value: (s: Stats) => number; title: string }
const nav: { to: string; icon: string; label: string; count?: Counter }[] = [
  { to: '/', icon: 'overview', label: 'Overview' },
  { to: '/alerts', icon: 'alert', label: 'Alerts', count: { value: (s) => s.alerts, title: 'alerts in 24 h' } },
  { to: '/decisions', icon: 'ban', label: 'Decisions', count: { value: (s) => s.activeDecisions, title: 'IPs banned right now' } },
  { to: '/waf', icon: 'waf', label: 'WAF', count: { value: (s) => s.waf, title: 'WAF detections in 24 h' } },
  { to: '/allowlists', icon: 'allow', label: 'Allowlists' },
]

// Sidebar counters (24 h), refreshed every minute.
const counts = ref<Stats | null>(null)
async function loadCounts() {
  if (!session.user) return
  try {
    counts.value = await api.stats('24h')
  } catch {
    counts.value = null
  }
}
watch(() => session.user, loadCounts, { immediate: true })
setInterval(() => document.visibilityState === 'visible' && loadCounts(), 60000)
const isActive = (to: string) => (to === '/' ? route.path === '/' : route.path.startsWith(to))

const health = ref<Health | null>(null)
async function checkHealth() {
  if (!session.user) return
  try {
    health.value = await api.health()
  } catch {
    health.value = null
  }
}
watch(() => session.user, checkHealth, { immediate: true })
setInterval(() => document.visibilityState === 'visible' && checkHealth(), 30000)
watch(() => route.fullPath, () => (navOpen.value = false))

async function logout() {
  await api.logout().catch(() => {})
  session.user = ''
  router.push({ name: 'login' })
}
</script>

<template>
  <RouterView v-if="isPublic" />
  <div v-else class="flex min-h-dvh bg-side">
    <!-- Sidebar -->
    <aside
      class="fixed inset-y-0 left-0 z-30 flex w-60 flex-col bg-side transition-transform max-lg:border-r max-lg:border-line lg:translate-x-0"
      :class="navOpen ? 'translate-x-0' : '-translate-x-full'"
    >
      <div class="flex items-center gap-2.5 px-5 pt-5 pb-6">
        <img :src="logo" alt="" class="size-8" />
        <div>
          <div class="text-[17px] leading-tight font-semibold tracking-tight">Rempart</div>
          <div class="text-[11px] text-ink-3">CrowdSec · console</div>
        </div>
      </div>
      <nav class="flex-1 space-y-0.5 px-3" aria-label="Main navigation">
        <RouterLink
          v-for="n in nav"
          :key="n.to"
          :to="n.to"
          class="flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors"
          :class="isActive(n.to) ? 'bg-surface text-ink shadow-sm shadow-shadow/5 ring-1 ring-line' : 'text-ink-2 hover:bg-surface/60 hover:text-ink'"
          :aria-current="isActive(n.to) ? 'page' : undefined"
        >
          <Icon :name="n.icon" :size="17" :class="isActive(n.to) && 'text-brand'" />
          <span class="flex-1">{{ n.label }}</span>
          <span
            v-if="n.count && counts"
            class="min-w-6 rounded-full px-1.5 py-px text-center text-[11px] font-semibold tabular-nums"
            :class="isActive(n.to) ? 'bg-brand/12 text-brand' : 'bg-surface-3 text-ink-2'"
            :title="`${num(n.count.value(counts))} ${n.count.title}`"
          >{{ num(n.count.value(counts)) }}</span>
        </RouterLink>
      </nav>
      <div class="space-y-3 p-4">
        <div class="flex items-center gap-2.5 text-xs" :title="health?.error">
          <span
            class="pulse-dot relative size-2 rounded-full"
            :class="health?.lapi === 'ok' ? 'bg-ok text-ok' : 'bg-crit text-crit'"
          />
          <span class="text-ink-2">
            <template v-if="!health">Status unknown</template>
            <template v-else-if="health.lapi === 'ok'">LAPI connected</template>
            <template v-else>LAPI unreachable</template>
          </span>
          <span v-if="health?.source === 'mock'" class="chip ml-auto !text-[10px] !text-warn">demo</span>
        </div>
        <div class="flex items-center gap-2">
          <span class="flex size-7 items-center justify-center rounded-full bg-surface text-ink-2 ring-1 ring-line"><Icon name="user" :size="14" /></span>
          <span class="flex-1 truncate text-sm text-ink-2">{{ session.user }}</span>
          <button
            class="rounded-md p-1.5 text-ink-3 hover:bg-surface hover:text-ink"
            :title="theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'"
            :aria-label="theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'"
            @click="toggleTheme"
          >
            <Icon :name="theme === 'dark' ? 'sun' : 'moon'" :size="16" />
          </button>
          <button class="rounded-md p-1.5 text-ink-3 hover:bg-surface hover:text-ink" title="Log out" aria-label="Log out" @click="logout">
            <Icon name="logout" :size="16" />
          </button>
        </div>
      </div>
    </aside>
    <div v-if="navOpen" class="fixed inset-0 z-20 bg-scrim/40 lg:hidden" @click="navOpen = false" />

    <!-- Main -->
    <main class="min-w-0 flex-1 lg:py-2 lg:pr-2 lg:pl-60">
      <div class="min-h-dvh bg-bg lg:min-h-[calc(100dvh-1rem)] lg:rounded-2xl lg:border lg:border-line lg:shadow-sm lg:shadow-shadow/5">
      <div class="sticky top-0 z-10 flex items-center gap-3 border-b border-line bg-bg/80 px-4 py-3 backdrop-blur lg:hidden">
        <button class="rounded-md p-1.5 text-ink-2" aria-label="Menu" @click="navOpen = true"><Icon name="menu" :size="18" /></button>
        <img :src="logo" alt="" class="size-6" />
        <span class="font-semibold">Rempart</span>
      </div>
      <div class="mx-auto max-w-[1400px] px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
        <RouterView />
      </div>
      </div>
    </main>
    <Toasts />
  </div>
</template>
