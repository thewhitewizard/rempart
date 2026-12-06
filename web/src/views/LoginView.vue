<script setup lang="ts">
import { nextTick, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api, ApiError, session } from '../lib/api'
import Icon from '../components/Icon.vue'
import logo from '../assets/logo-mark.svg'

const router = useRouter()
const route = useRoute()
const user = ref('admin')
const password = ref('')
const code = ref('')
const needCode = ref(false)
const error = ref('')
const busy = ref(false)
const codeInput = ref<HTMLInputElement>()

async function submit() {
  error.value = ''
  busy.value = true
  try {
    const r = await api.login(user.value, password.value, needCode.value ? code.value : undefined)
    session.user = r.user
    const next = typeof route.query.next === 'string' && route.query.next.startsWith('/') && !route.query.next.startsWith('//') ? route.query.next : '/'
    router.replace(next)
  } catch (e) {
    if (e instanceof ApiError && e.body.totpRequired) {
      const first = !needCode.value
      needCode.value = true
      if (!first) error.value = e.message
      code.value = ''
      await nextTick()
      codeInput.value?.focus()
    } else {
      error.value = e instanceof Error ? e.message : 'Error'
    }
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="grid-bg relative flex min-h-dvh items-center justify-center overflow-hidden p-4">
    <div class="pointer-events-none absolute top-1/2 left-1/2 size-[640px] -translate-x-1/2 -translate-y-1/2 rounded-full bg-brand/5 blur-3xl" />
    <div class="relative w-full max-w-sm">
      <div class="mb-8 flex flex-col items-center text-center">
        <img :src="logo" alt="" class="mb-4 size-14" />
        <h1 class="text-2xl font-semibold tracking-tight">Rempart</h1>
        <p class="mt-1 text-sm text-ink-3">CrowdSec console</p>
      </div>
      <form class="card space-y-4 p-6 shadow-2xl shadow-shadow/10" @submit.prevent="submit">
        <template v-if="!needCode">
          <label class="block">
            <span class="mb-1.5 block text-xs font-medium text-ink-2">User</span>
            <input v-model="user" class="input" autocomplete="username" required autofocus />
          </label>
          <label class="block">
            <span class="mb-1.5 block text-xs font-medium text-ink-2">Password</span>
            <input v-model="password" type="password" class="input" autocomplete="current-password" required />
          </label>
        </template>
        <label v-else class="block">
          <span class="mb-1.5 flex items-center gap-1.5 text-xs font-medium text-ink-2"><Icon name="key" :size="13" />Authenticator app code</span>
          <input
            ref="codeInput"
            v-model="code"
            class="input text-center font-mono text-lg tracking-[0.5em]"
            inputmode="numeric"
            autocomplete="one-time-code"
            pattern="[0-9]{6}"
            maxlength="6"
            placeholder="••••••"
            required
          />
        </label>
        <p v-if="error" class="flex items-center gap-2 rounded-lg border border-crit/30 bg-crit/10 px-3 py-2 text-sm text-crit" role="alert">
          <Icon name="alert" :size="15" />{{ error }}
        </p>
        <button class="btn btn-primary w-full py-2" :disabled="busy">{{ busy ? 'Checking…' : needCode ? 'Verify' : 'Log in' }}</button>
        <button v-if="needCode" type="button" class="w-full text-xs text-ink-3 hover:text-ink-2" @click="needCode = false; error = ''">Back</button>
      </form>
      <p class="mt-6 text-center text-[11px] text-ink-3">Restricted access · failed attempts are limited</p>
    </div>
  </div>
</template>
