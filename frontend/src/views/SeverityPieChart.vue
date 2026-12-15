<template>
  <div class="pie-figure">
    <svg viewBox="0 0 320 320" role="img" :aria-label="label">
      <circle cx="160" cy="160" r="150" fill="#eef2f4" />
      <template v-if="slices.length === 1">
        <circle cx="160" cy="160" r="150" :fill="slices[0].color" />
      </template>
      <template v-else>
        <path v-for="slice in slices" :key="slice.level" :d="slice.path" :fill="slice.color"
          stroke="#fff" stroke-width="2" stroke-linejoin="round" />
      </template>
      <circle cx="160" cy="160" r="72" fill="#fff" />
      <text x="160" y="152" text-anchor="middle" class="pie-total">{{ total }}</text>
      <text x="160" y="181" text-anchor="middle" class="pie-caption">事件</text>
    </svg>
    <p v-if="!total" class="pie-empty">该时段暂无事件</p>
  </div>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { severityColor, severityLevels } from './severityPresentation'

const props = defineProps<{ counts: Record<string, number> }>()

const total = computed(() => severityLevels.reduce(
  (sum, level) => sum + (props.counts[String(level)] ?? 0), 0,
))

type Slice = { level: number; color: string; path: string }

const slices = computed<Slice[]>(() => {
  if (!total.value) return []
  const result: Slice[] = []
  let angle = -Math.PI / 2
  for (const level of severityLevels) {
    const count = props.counts[String(level)] ?? 0
    if (!count) continue
    const end = angle + (count / total.value) * Math.PI * 2
    result.push({ level, color: severityColor(level), path: slicePath(angle, end) })
    angle = end
  }
  return result
})

const label = computed(() => {
  if (!total.value) return '严重程度分布：该时段暂无事件'
  return `严重程度分布：${slices.value.map(
    slice => `严重度 ${slice.level} ${props.counts[String(slice.level)] ?? 0} 条`,
  ).join('，')}`
})

function point(angle: number): [number, number] {
  return [160 + 150 * Math.cos(angle), 160 + 150 * Math.sin(angle)]
}

function slicePath(start: number, end: number) {
  const [startX, startY] = point(start)
  const [endX, endY] = point(end)
  const large = end - start > Math.PI ? 1 : 0
  return `M 160 160 L ${startX.toFixed(2)} ${startY.toFixed(2)} A 150 150 0 ${large} 1 ${endX.toFixed(2)} ${endY.toFixed(2)} Z`
}
</script>

<style scoped>
.pie-figure { display: grid; align-content: center; justify-items: center; gap: 10px; min-width: 0; }
.pie-figure svg { display: block; width: min(100%, 360px); height: auto; }
.pie-total { fill: #0f172a; font-size: 34px; font-weight: 700; letter-spacing: -.04em; }
.pie-caption { fill: #64748b; font-size: 12px; }
.pie-empty { margin: 0; color: var(--muted); font-size: 11px; text-align: center; }
</style>
