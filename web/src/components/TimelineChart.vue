<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import type { Bucket } from '../lib/api'
import { num } from '../lib/format'

const props = defineProps<{ buckets: Bucket[]; bucketSeconds: number; height?: number; fill?: boolean }>()

const series = [
  { key: 'bans', label: 'Bans', color: 'var(--color-s-ban)' },
  { key: 'waf', label: 'WAF detections', color: 'var(--color-s-waf)' },
  { key: 'others', label: 'Others', color: 'var(--color-s-other)' },
] as const

const el = ref<HTMLElement>()
const width = ref(600)
const height = ref(props.height ?? 220)
const pad = { l: 34, r: 8, t: 10, b: 24 }
let ro: ResizeObserver | undefined
onMounted(() => {
  ro = new ResizeObserver(([e]) => {
    width.value = Math.max(280, e.contentRect.width)
    if (props.fill) height.value = Math.max(220, Math.floor(e.contentRect.height))
  })
  if (el.value) ro.observe(el.value)
})
onUnmounted(() => ro?.disconnect())

const visibleSeries = computed(() => series.filter((s) => props.buckets.some((b) => b[s.key] > 0)))

const total = (b: Bucket) => b.bans + b.waf + b.others
const yMax = computed(() => {
  const m = Math.max(1, ...props.buckets.map(total))
  const step = niceStep(m / 4)
  return Math.ceil(m / step) * step
})
function niceStep(raw: number) {
  const p = Math.pow(10, Math.floor(Math.log10(Math.max(raw, 1))))
  const n = raw / p
  return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p
}
const ticks = computed(() => {
  const step = niceStep(yMax.value / 4)
  const out: number[] = []
  for (let v = 0; v <= yMax.value; v += step) out.push(v)
  return out
})

const innerW = computed(() => width.value - pad.l - pad.r)
const innerH = computed(() => height.value - pad.t - pad.b)
const band = computed(() => innerW.value / Math.max(1, props.buckets.length))
const barW = computed(() => Math.max(2, Math.min(34, band.value * 0.7)))
const y = (v: number) => pad.t + innerH.value - (v / yMax.value) * innerH.value

// Each segment is a rounded block, 2 px from the next; a pale column (track) marks the time slot.
const GAP = 2
const bars = computed(() =>
  props.buckets.map((b, i) => {
    const x = pad.l + i * band.value + (band.value - barW.value) / 2
    let acc = 0
    const segs: { x: number; y: number; w: number; h: number; r: number; color: string }[] = []
    series
      .filter((s) => b[s.key] > 0)
      .forEach((s, j) => {
        const v = b[s.key]
        const yb = y(acc) - (j > 0 ? GAP : 0)
        const yt = y(acc + v)
        acc += v
        const h = Math.max(2, yb - yt)
        segs.push({ x, y: yb - h, w: barW.value, h, r: Math.min(4, h / 2, barW.value / 2), color: s.color })
      })
    return { x, segs, b }
  }),
)

function fmtTick(iso: string, long = false) {
  const d = new Date(iso)
  if (props.bucketSeconds >= 86400) return d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short' })
  if (props.bucketSeconds >= 21600 || long)
    return d.toLocaleString('en-GB', { weekday: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
  return d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })
}
const xLabels = computed(() => {
  const n = props.buckets.length
  const every = Math.max(1, Math.ceil(n / Math.max(2, Math.floor(innerW.value / 90))))
  return props.buckets
    .map((b, i) => ({ i, t: b.t }))
    .filter(({ i }) => i % every === 0)
    .map(({ i, t }) => ({ x: pad.l + i * band.value + band.value / 2, label: fmtTick(t) }))
})

const hover = ref<number | null>(null)
const tip = computed(() => {
  if (hover.value === null) return null
  const b = props.buckets[hover.value]
  const x = pad.l + hover.value * band.value + band.value / 2
  const end = new Date(new Date(b.t).getTime() + props.bucketSeconds * 1000)
  return {
    left: Math.min(Math.max(x, 90), width.value - 90),
    title: `${fmtTick(b.t, true)} → ${end.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })}`,
    rows: series.map((s) => ({ ...s, v: b[s.key] })),
    total: total(b),
  }
})
</script>

<template>
  <div :class="fill && 'flex h-full flex-col'">
    <div class="mb-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-ink-2" aria-label="Legend">
      <span v-for="s in visibleSeries" :key="s.key" class="inline-flex items-center gap-1.5">
        <span class="size-2.5 rounded-sm" :style="{ background: s.color }" />{{ s.label }}
      </span>
    </div>
    <div ref="el" class="relative" :class="fill && 'min-h-[220px] flex-1'" @mouseleave="hover = null">
      <svg :width="width" :height="height" role="img" :class="fill && 'absolute inset-0'" aria-label="Activity per period" class="block select-none">
        <g>
          <template v-for="t in ticks" :key="t">
            <line :x1="pad.l" :x2="width - pad.r" :y1="y(t)" :y2="y(t)" stroke="var(--color-line)" :stroke-dasharray="t === 0 ? '' : '2 4'" />
            <text :x="pad.l - 8" :y="y(t) + 3.5" text-anchor="end" class="fill-ink-3 text-[10px] tabular-nums">{{ num(t) }}</text>
          </template>
        </g>
        <g v-for="(bar, i) in bars" :key="i">
          <rect :x="bar.x" :y="pad.t" :width="barW" :height="innerH" :rx="Math.min(4, barW / 2)" :fill="hover === i ? 'var(--color-line)' : 'var(--color-track)'" />
          <rect v-for="(s, j) in bar.segs" :key="j" :x="s.x" :y="s.y" :width="s.w" :height="s.h" :rx="s.r" :fill="s.color" />
          <rect
            :x="pad.l + i * band"
            :y="pad.t"
            :width="band"
            :height="innerH"
            fill="transparent"
            @mouseenter="hover = i"
          />
        </g>
        <text v-for="l in xLabels" :key="l.x" :x="l.x" :y="height - 6" text-anchor="middle" class="fill-ink-3 text-[10px]">
          {{ l.label }}
        </text>
      </svg>
      <div
        v-if="tip"
        class="pointer-events-none absolute top-0 z-10 w-44 -translate-x-1/2 rounded-lg border border-line-strong bg-surface-2/95 px-3 py-2 text-xs shadow-xl shadow-shadow/10 backdrop-blur"
        :style="{ left: tip.left + 'px' }"
      >
        <div class="mb-1.5 font-medium text-ink-2">{{ tip.title }}</div>
        <div v-for="r in tip.rows" :key="r.key" class="flex items-center justify-between gap-3 py-0.5">
          <span class="inline-flex items-center gap-1.5 text-ink-2"><span class="size-2 rounded-sm" :style="{ background: r.color }" />{{ r.label }}</span>
          <span class="font-semibold tabular-nums text-ink">{{ r.v }}</span>
        </div>
        <div class="mt-1 flex justify-between border-t border-line pt-1 text-ink-2">
          <span>Total</span><span class="font-semibold tabular-nums text-ink">{{ tip.total }}</span>
        </div>
      </div>
    </div>
    <details class="mt-2 text-xs text-ink-3">
      <summary class="cursor-pointer select-none hover:text-ink-2">Show as table</summary>
      <div class="mt-2 max-h-56 overflow-auto rounded-lg border border-line">
        <table class="w-full text-left tabular-nums">
          <thead class="sticky top-0 bg-surface-2">
            <tr><th class="th">Period</th><th v-for="s in series" :key="s.key" class="th text-right">{{ s.label }}</th></tr>
          </thead>
          <tbody>
            <tr v-for="b in buckets" :key="b.t" class="border-t border-line">
              <td class="px-3 py-1">{{ fmtTick(b.t, true) }}</td>
              <td v-for="s in series" :key="s.key" class="px-3 py-1 text-right text-ink-2">{{ b[s.key] }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </details>
  </div>
</template>
