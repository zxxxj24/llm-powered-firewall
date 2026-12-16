<template>
  <svg class="sparkline" viewBox="0 0 132 44" preserveAspectRatio="none" role="img"
    :aria-label="label" aria-hidden="true">
    <defs>
      <linearGradient :id="fillId" x1="0" y1="0" x2="0" y2="1">
        <stop :stop-color="color" stop-opacity=".2" />
        <stop offset="1" :stop-color="color" stop-opacity="0" />
      </linearGradient>
    </defs>
    <path v-if="values.length" :d="area" :fill="'url(#' + fillId + ')'" />
    <path v-if="values.length" :d="line" :stroke="color" class="sparkline-path" />
    <path v-else d="M 4 30 L 128 30" :stroke="color" class="sparkline-path sparkline-empty" />
  </svg>
</template>

<script setup lang="ts">
import { computed, useId } from 'vue'

const props = defineProps<{
  values: number[]
  color: string
  label?: string
}>()

const fillId = useId()
const line = computed(() => buildPath(props.values))
const area = computed(() => `${line.value} L 128 40 L 4 40 Z`)
const label = computed(() => props.label ?? '趋势图')

function point(index: number, value: number): [number, number] {
  const count = Math.max(1, props.values.length - 1)
  const x = 4 + (124 * index) / count
  const peak = Math.max(1, ...props.values)
  const y = 38 - (30 * value) / peak
  return [x, y]
}

function buildPath(values: number[]) {
  if (!values.length) return ''
  const points = values.map((value, index) => point(index, value))
  const [firstX, firstY] = points[0]
  return points.slice(1).reduce((path, [x, y], index) => {
    const [previousX, previousY] = points[index]
    const middle = (x + previousX) / 2
    return `${path} C ${middle} ${previousY} ${middle} ${y} ${x} ${y}`
  }, `M ${firstX} ${firstY}`)
}
</script>

<style scoped>
.sparkline { display: block; width: 100%; height: 44px; overflow: visible; }
.sparkline-path { fill: none; stroke-width: 2; stroke-linecap: round; vector-effect: non-scaling-stroke; }
.sparkline-empty { opacity: .35; stroke-dasharray: 4 4; }
</style>
