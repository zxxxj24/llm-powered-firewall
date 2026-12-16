<template>
  <section class="panel trend-card" :class="[tone, { compact }]" :style="{ '--series': swatches[1] }">
    <div class="trend-heading">
      <div class="trend-title">
        <h3>{{ title }}</h3>
        <span class="trend-peak">峰值 <strong>{{ peak }}</strong></span>
      </div>
      <slot name="actions" />
    </div>
    <slot />
    <div v-if="active" class="trend-plot">
      <svg viewBox="0 0 440 164" role="img" :aria-label="title" preserveAspectRatio="none">
        <defs>
          <linearGradient :id="strokeId" x2="0%" y2="100%">
            <stop :stop-color="swatches[0]" /><stop offset="100%" :stop-color="swatches[1]" />
          </linearGradient>
          <linearGradient :id="fillId" x2="0%" y2="100%">
            <stop :stop-color="swatches[0]" stop-opacity=".16" /><stop offset="100%" :stop-color="swatches[1]" stop-opacity=".015" />
          </linearGradient>
        </defs>
        <line v-for="level in gridLevels" :key="level" x1="33" x2="424" :y1="y(level)" :y2="y(level)" class="plot-grid" />
        <text v-for="value in scale.labels" :key="value" x="27" :y="y(value) + 4" text-anchor="end">{{ number(value) }}</text>
        <path :d="area" :fill="'url(#' + fillId + ')'" />
        <path :d="line" :stroke="'url(#' + strokeId + ')'" class="plot-line" />
        <line :x1="x(activeIndex)" :x2="x(activeIndex)" y1="13" y2="135" class="plot-cursor" />
        <circle :cx="x(activeIndex)" :cy="y(active[metric])" r="3.6" class="plot-point" />
        <text v-for="index in ticks" :key="index" :x="x(index)" y="154" text-anchor="middle">{{ axisTime(buckets[index].starts_at) }}</text>
      </svg>
      <div class="plot-targets" :style="{ gridTemplateColumns: 'repeat(' + buckets.length + ', minmax(0, 1fr))' }">
        <button v-for="(bucket, index) in buckets" :key="bucket.starts_at" type="button"
          :aria-label="formatTime(bucket.starts_at) + '，' + bucket[metric] + ' 条'"
          :tabindex="index === activeIndex ? 0 : -1" @mouseenter="activeIndex = index" @focus="activeIndex = index"
          @click="activeIndex = index" @keydown.left.prevent="move($event, -1)" @keydown.right.prevent="move($event, 1)" />
      </div>
    </div>
    <div v-if="active && !compact" class="period-detail">
      <span>{{ period(active.starts_at, active.ends_at) }} <strong>· {{ active[metric] }} 条</strong></span>
      <router-link v-if="active[metric]" class="panel-link" :to="query(active)">查此时段 →</router-link>
    </div>
  </section>
</template>

<script setup lang="ts">
import { computed, ref, useId, watch } from 'vue'
import type { ThreatBucket, ThreatWindow } from '@/api/types'
import { formatTime } from './eventPresentation'

type Metric = 'attacks' | 'behavioral_alerts' | 'waf_rejections'
const props = defineProps<{ title: string; metric: Metric; tone: 'cool' | 'warm'; buckets: ThreatBucket[];
  window: ThreatWindow; generatedAt: string; compact?: boolean }>()
const filters: Record<Metric, Record<string, string>> = {
  attacks: { label: 'attack' },
  behavioral_alerts: { label: 'unknown', event_type: 'behavior_anomaly' },
  waf_rejections: { source: 'coraza', event_type: 'waf_rejection' },
}
const swatches = computed(() => props.tone === 'cool' ? ['#02c8c1', '#315ae4'] : ['#ef4270', '#f88c36'])
const strokeId = useId()
const fillId = useId()
const activeIndex = ref(0)
const active = computed(() => props.buckets[activeIndex.value])
const peak = computed(() => Math.max(0, ...props.buckets.map(row => row[props.metric])))

watch([() => props.buckets, () => props.metric], ([rows, metric]) => {
  const offset = [...rows].reverse().findIndex(row => row[metric] > 0)
  activeIndex.value = Math.max(0, rows.length - 1 - Math.max(0, offset))
}, { immediate: true })

const scale = computed(() => {
  const magnitude = 10 ** Math.floor(Math.log10(Math.max(1, peak.value)))
  const step = Math.max(1, Math.ceil(peak.value / magnitude / 4) * magnitude)
  const levels = Math.max(1, Math.ceil(peak.value / step))
  return { top: levels * step, labels: Array.from({ length: levels + 1 }, (_, index) => index * step) }
})
const gridLevels = computed(() => {
  const major = scale.value.labels.length - 1
  const divisions = major * Math.ceil(5 / major)
  return Array.from({ length: divisions + 1 }, (_, index) => index * scale.value.top / divisions)
})
const ticks = computed(() => {
  const last = props.buckets.length - 1
  return [...new Set([0, Math.round(last / 3), Math.round(last * 2 / 3), last])]
})
const line = computed(() => {
  const points = props.buckets.map((row, index) => ({ x: x(index), y: y(row[props.metric]) }))
  const first = points[0]
  if (!first) return ''
  return points.slice(1).reduce((path, point, index) => {
    const previous = points[index]
    const middle = (point.x + previous.x) / 2
    return path + ' C ' + middle + ' ' + previous.y + ' ' + middle + ' ' + point.y + ' ' + point.x + ' ' + point.y
  }, 'M ' + first.x + ' ' + first.y)
})
const area = computed(() => line.value + ' L 424 135 L 33 135 Z')

const clockFormat = new Intl.DateTimeFormat('zh-CN', { hour: '2-digit', minute: '2-digit', hour12: false })
const dayFormat = new Intl.DateTimeFormat('zh-CN', { month: '2-digit', day: '2-digit' })
const numberFormat = new Intl.NumberFormat('zh-CN', { notation: 'compact' })
function number(value: number) { return numberFormat.format(value) }
function x(index: number) { return 33 + 391 * index / Math.max(1, props.buckets.length - 1) }
function y(value: number) { return 135 - 119 * value / scale.value.top }
function axisTime(value: string) { return (props.window === '24h' ? clockFormat : dayFormat).format(new Date(value)) }
function period(start: string, end: string) {
  return dayFormat.format(new Date(start)) + ' ' + clockFormat.format(new Date(start)) + ' – '
    + (props.window === '24h' ? '' : dayFormat.format(new Date(end)) + ' ') + clockFormat.format(new Date(end))
}
function move(event: KeyboardEvent, direction: number) {
  const button = event.target as HTMLButtonElement
  const neighbor = direction < 0 ? button.previousElementSibling : button.nextElementSibling
  if (neighbor instanceof HTMLElement) neighbor.focus()
}
function query(bucket: ThreatBucket) {
  return { name: 'events', query: { ...filters[props.metric], start_time: bucket.starts_at, end_time: bucket.ends_at,
    end_time_exclusive: bucket.ends_at === props.generatedAt ? undefined : 'true' } }
}
</script>

<style scoped>
.trend-card { display: flex; flex-direction: column; min-width: 0; padding: 21px 22px 16px; }
.trend-heading { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 12px; }
.trend-title { display: flex; align-items: center; gap: 10px; min-width: 0; }
.trend-heading h3 { margin: 0; font-size: 15px; font-weight: 700; white-space: nowrap; }
.trend-peak { display: inline-flex; align-items: baseline; gap: 4px; white-space: nowrap; padding: 3px 9px; border-radius: 20px;
  background: #eaf8f7; color: #168f87; font-size: 10.5px; }
.trend-peak strong { color: inherit; font-size: 12px; font-variant-numeric: tabular-nums; }
.trend-actions { display: flex; align-items: center; gap: 8px; }
.trend-actions :deep(.el-radio-group) { padding: 2px; border-radius: 9px; background: #f1f6fc; }
.trend-actions :deep(.el-radio-button__inner) { padding: 5px 9px; border: 0; border-radius: 7px; background: transparent; box-shadow: none; font-size: 10px; }
.trend-actions :deep(.el-radio-button.is-active .el-radio-button__inner) { background: #fff; color: var(--primary); box-shadow: 0 2px 7px rgba(18, 80, 110, .12); }
.trend-plot { position: relative; margin-top: 6px; flex: 1; }
.trend-plot svg { display: block; width: 100%; height: 182px; overflow: visible; }
.trend-card.compact { padding: 14px 19px 8px; }
.trend-card.compact .trend-heading { margin-bottom: 4px; }
.trend-card.compact .trend-plot { margin-top: 0; }
.trend-card.compact .trend-plot svg { height: 118px; }
.trend-plot text { font-size: 11px; font-variant-numeric: tabular-nums; fill: var(--muted); }
.plot-grid { stroke: #e9eef0; }
.plot-cursor { stroke: #c5d3d5; stroke-dasharray: 3 4; }
.plot-line { fill: none; stroke-width: 2.6; stroke-linecap: round; vector-effect: non-scaling-stroke; }
.plot-point { fill: var(--series); stroke: white; stroke-width: 1.35; }
.plot-targets { position: absolute; inset: 5% 2% 18% 6%; display: grid; }
.plot-targets button { grid-row: 1; min-width: 0; border: 0; background: transparent; padding: 0; }
.plot-targets button:focus-visible { outline: 2px solid var(--primary); outline-offset: -2px; }
.period-detail { display: flex; justify-content: space-between; flex-wrap: wrap; gap: 4px 10px; margin-top: 3px;
  color: var(--muted); font-size: 11px; font-variant-numeric: tabular-nums; }
.period-detail strong { color: var(--text); }
@media (max-width: 540px) {
  .trend-card { padding: 14px; }
  .trend-plot svg { height: 145px; }
  .trend-plot text { font-size: 14px; }
}
</style>
