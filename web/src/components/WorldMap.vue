<script setup lang="ts">
import { computed, ref } from 'vue'
import type { Count, GeoPoint } from '../lib/api'
import { countryName, num } from '../lib/format'
import { COLS, DOTS, LAT0, LON0, ROWS, STEP } from '../assets/world-dots'

// Dotted map (equirectangular): one disc per attack origin, one arc towards the server.
const props = defineProps<{ points: GeoPoint[]; home: [number, number]; countries: Count[] }>()
const emit = defineEmits<{ select: [country: string] }>()

const W = COLS
const H = ROWS
const px = (lon: number) => (lon - LON0) / STEP
const py = (lat: number) => (LAT0 - lat) / STEP

// Background: a single <path> of small discs, much lighter than 3,900 elements.
const R = 0.3
const landPath = DOTS.map((i) => {
  const x = (i % COLS) + 0.5
  const y = Math.floor(i / COLS) + 0.5
  return `M${(x - R).toFixed(2)} ${y}a${R} ${R} 0 1 0 ${2 * R} 0a${R} ${R} 0 1 0 ${-2 * R} 0`
}).join('')

const home = computed(() => ({ x: px(props.home[1]), y: py(props.home[0]) }))
const max = computed(() => Math.max(1, ...props.points.map((p) => p.count)))

const marks = computed(() =>
  props.points
    .filter((p) => p.lat <= LAT0 && p.lat >= LAT0 - ROWS * STEP)
    .map((p, i) => {
      const x = px(p.lon)
      const y = py(p.lat)
      const r = 0.55 + 1.5 * Math.sqrt(p.count / max.value)
      const dx = home.value.x - x
      const dy = home.value.y - y
      const dist = Math.hypot(dx, dy)
      // Arc towards the server, bulging north; only for the 30 biggest origins.
      let arc = ''
      if (i < 30 && dist > 2) {
        const cx = (x + home.value.x) / 2
        const cy = Math.min(y, home.value.y) - Math.min(18, dist * 0.28)
        arc = `M${x.toFixed(2)} ${y.toFixed(2)}Q${cx.toFixed(2)} ${cy.toFixed(2)} ${home.value.x.toFixed(2)} ${home.value.y.toFixed(2)}`
      }
      return { p, x, y, r, arc }
    })
    .reverse(), // biggest drawn last, on top
)

const hover = ref<(typeof marks.value)[number] | null>(null)
const topCountries = computed(() => props.countries.slice(0, 5))
</script>

<template>
  <div class="relative">
    <div class="relative" @mouseleave="hover = null">
      <svg :viewBox="`0 0 ${W} ${H}`" class="block h-auto w-full select-none" role="img" aria-label="Map of attack origins, with an arc towards the server">
        <path :d="landPath" fill="var(--color-line-strong)" />
        <g fill="none" stroke="var(--color-hit)" stroke-linecap="round">
          <path
            v-for="m in marks.filter((m) => m.arc)"
            :key="'a' + m.p.lat + m.p.lon"
            :d="m.arc"
            :stroke-opacity="hover && hover !== m ? 0.15 : 0.55"
            vector-effect="non-scaling-stroke"
            stroke-width="1.25"
          />
        </g>
        <g>
          <g v-for="m in marks" :key="'p' + m.p.lat + m.p.lon">
            <circle :cx="m.x" :cy="m.y" :r="m.r + 0.45" fill="var(--color-hit)" fill-opacity="0.18" />
            <circle
              :cx="m.x"
              :cy="m.y"
              :r="m.r"
              fill="var(--color-hit)"
              stroke="var(--color-surface)"
              stroke-width="1.5"
              vector-effect="non-scaling-stroke"
              :fill-opacity="hover && hover !== m ? 0.45 : 1"
            />
            <circle
              :cx="m.x"
              :cy="m.y"
              :r="Math.max(m.r, 1.8)"
              fill="transparent"
              class="cursor-pointer"
              @mouseenter="hover = m"
              @click="m.p.country && emit('select', m.p.country)"
            />
          </g>
        </g>
        <!-- the server -->
        <g :transform="`translate(${home.x} ${home.y})`" class="pointer-events-none">
          <circle r="2.6" fill="var(--color-brand)" fill-opacity="0.15" class="map-pulse" />
          <circle r="1.1" fill="var(--color-brand)" stroke="var(--color-surface)" stroke-width="2" vector-effect="non-scaling-stroke" />
        </g>
      </svg>

      <div
        v-if="hover"
        class="pointer-events-none absolute z-10 w-52 -translate-x-1/2 -translate-y-[calc(100%+12px)] rounded-lg border border-line-strong bg-surface/95 px-3 py-2 text-xs shadow-xl shadow-shadow/10 backdrop-blur"
        :style="{ left: `${(hover.x / W) * 100}%`, top: `${(hover.y / H) * 100}%` }"
      >
        <div class="font-medium text-ink">{{ hover.p.country ? countryName(hover.p.country) : 'Unknown origin' }}</div>
        <div v-if="hover.p.as" class="truncate text-ink-3">{{ hover.p.as }}</div>
        <div class="mt-1.5 flex justify-between border-t border-line pt-1.5 text-ink-2">
          <span>Alerts</span><span class="font-semibold tabular-nums text-ink">{{ num(hover.p.count) }}</span>
        </div>
        <div class="flex justify-between text-ink-2">
          <span>Addresses</span><span class="font-semibold tabular-nums text-ink">{{ num(hover.p.ips) }}</span>
        </div>
      </div>
    </div>

    <div class="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-ink-3">
      <span class="inline-flex items-center gap-1.5"><span class="size-2 rounded-full bg-hit" />origin (size = number of alerts)</span>
      <span class="inline-flex items-center gap-1.5"><span class="size-2 rounded-full bg-brand" />your server</span>
    </div>

    <!-- Top origins: overlaid on large screens, below otherwise -->
    <div
      v-if="topCountries.length"
      class="mt-3 rounded-xl border border-line bg-surface/90 p-3 backdrop-blur md:absolute md:right-0 md:bottom-6 md:mt-0 md:w-56 md:shadow-lg md:shadow-shadow/10"
    >
      <div class="mb-1.5 text-[10.5px] font-semibold tracking-wider text-ink-3 uppercase">Top origins</div>
      <ul>
        <li v-for="c in topCountries" :key="c.key">
          <button class="flex w-full items-center gap-2 rounded-md px-1 py-1 text-left text-[13px] hover:bg-surface-2" @click="emit('select', c.key)">
            <span class="w-7 rounded bg-surface-3 py-px text-center font-mono text-[10px] font-semibold text-ink-2">{{ c.key }}</span>
            <span class="flex-1 truncate text-ink">{{ countryName(c.key) }}</span>
            <span class="font-semibold tabular-nums text-ink">{{ num(c.count) }}</span>
          </button>
        </li>
      </ul>
    </div>
  </div>
</template>

<style scoped>
.map-pulse {
  transform-origin: center;
  transform-box: fill-box;
  animation: map-pulse 2.4s ease-out infinite;
}
@keyframes map-pulse {
  0% { transform: scale(0.6); opacity: 1; }
  100% { transform: scale(2.4); opacity: 0; }
}
@media (prefers-reduced-motion: reduce) {
  .map-pulse { animation: none; }
}
</style>
