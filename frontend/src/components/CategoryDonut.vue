<template>
  <div class="category-donut" role="img" :aria-label="label">
    <svg viewBox="0 0 200 200">
      <circle cx="100" cy="100" r="76" fill="none" stroke="#eef3fa" stroke-width="27" />
      <circle
        v-for="segment in visibleSegments"
        :key="segment.key"
        cx="100"
        cy="100"
        r="76"
        fill="none"
        :stroke="segment.color"
        stroke-width="27"
        :stroke-dasharray="`${segment.length} ${circumference - segment.length}`"
        :stroke-dashoffset="-segment.offset"
        transform="rotate(-90 100 100)"
      />
      <text x="100" y="94" text-anchor="middle" class="donut-total">{{ total }}</text>
      <text x="100" y="119" text-anchor="middle" class="donut-caption">总事件</text>
    </svg>
  </div>
</template>

<script setup lang="ts">
import { computed } from 'vue'

type Segment = { key: string; label: string; count: number; color: string }
const props = defineProps<{ segments: Segment[] }>()
const circumference = 2 * Math.PI * 76
const total = computed(() => props.segments.reduce((sum, item) => sum + item.count, 0))
const slices = computed(() => {
  let offset = 0
  return props.segments.flatMap((segment) => {
    if (!segment.count || !total.value) return []
    const length = (segment.count / total.value) * circumference
    const slice = { ...segment, length, offset }
    offset += length
    return [slice]
  })
})
const visibleSegments = computed(() => slices.value)
const label = computed(() => {
  if (!total.value) return '威胁等级分布：暂无事件'
  return `威胁等级分布：${props.segments.map(item => `${item.label} ${item.count}`).join('，')}`
})
</script>

<style scoped>
.category-donut { display: grid; place-items: center; min-width: 0; }
.category-donut svg { display: block; width: min(100%, 210px); height: auto; overflow: visible; }
.donut-total { fill: #17324f; font-size: 36px; font-weight: 800; letter-spacing: -.04em; }
.donut-caption { fill: #8a9bb0; font-size: 12px; font-weight: 500; }
</style>
