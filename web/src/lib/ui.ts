import { onMounted, onUnmounted, reactive, ref, watch, type Ref } from 'vue'

export interface Toast {
  id: number
  kind: 'ok' | 'error'
  text: string
}

export const toasts = reactive<Toast[]>([])
let nextToast = 1

export function toast(text: string, kind: Toast['kind'] = 'ok') {
  const id = nextToast++
  toasts.push({ id, kind, text })
  setTimeout(() => {
    const i = toasts.findIndex((t) => t.id === id)
    if (i >= 0) toasts.splice(i, 1)
  }, kind === 'error' ? 7000 : 3500)
}

/** A clock that ticks every `ms`, for countdowns and relative times. */
export function useNow(ms = 1000): Ref<number> {
  const now = ref(Date.now())
  let t: ReturnType<typeof setInterval>
  onMounted(() => (t = setInterval(() => (now.value = Date.now()), ms)))
  onUnmounted(() => clearInterval(t))
  return now
}

/**
 * Loads data, reloads when `deps` change and every `refreshMs` while the tab is visible.
 * Keeps the previous data during reloads so the page doesn't flash.
 */
export function useResource<T>(loader: () => Promise<T>, opts: { refreshMs?: number; deps?: () => unknown } = {}) {
  const data = ref<T | null>(null) as Ref<T | null>
  const error = ref('')
  const loading = ref(false)
  let seq = 0

  async function load() {
    const my = ++seq
    loading.value = true
    try {
      const v = await loader()
      if (my === seq) {
        data.value = v
        error.value = ''
      }
    } catch (e) {
      if (my === seq) error.value = e instanceof Error ? e.message : String(e)
    } finally {
      if (my === seq) loading.value = false
    }
  }

  let timer: ReturnType<typeof setInterval> | undefined
  onMounted(() => {
    load()
    if (opts.refreshMs) {
      timer = setInterval(() => {
        if (document.visibilityState === 'visible') load()
      }, opts.refreshMs)
    }
  })
  onUnmounted(() => timer && clearInterval(timer))
  if (opts.deps) watch(opts.deps, load)

  return { data, error, loading, reload: load }
}

export async function copy(text: string) {
  try {
    await navigator.clipboard.writeText(text)
    toast(`Copied: ${text}`)
  } catch {
    toast('Could not copy', 'error')
  }
}
