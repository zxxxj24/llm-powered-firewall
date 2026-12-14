<template>
  <div class="globe-figure">
    <div class="globe-orbit" aria-hidden="true">
      <div class="globe-sphere"><canvas ref="canvas" /></div>
    </div>
    <span>地理底图 · 暂无 IP 地理归属数据</span>
  </div>
</template>

<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue'
import land from '@/assets/world-land-points.json'

// Land geometry from Natural Earth 1:110m, public domain. Points are sampled in tenths of a degree.
const canvas = ref<HTMLCanvasElement | null>(null)
const rad = Math.PI / 180
const cameraLatitude = 24 * rad
const cameraLongitude = 20 * rad
const sine = Math.sin(cameraLatitude)
const cosine = Math.cos(cameraLatitude)
const points: { x: number; y: number; depth: number }[] = []

for (let index = 0; index < land.length; index += 2) {
  const longitude = land[index] * rad / 10 - cameraLongitude
  const latitude = land[index + 1] * rad / 10
  const east = Math.cos(latitude) * Math.sin(longitude)
  const north = Math.sin(latitude)
  const forward = Math.cos(latitude) * Math.cos(longitude)
  const depth = north * sine + forward * cosine
  if (depth > 0.06) points.push({ x: east, y: north * cosine - forward * sine, depth })
}

function draw() {
  const target = canvas.value
  if (!target) return
  const size = target.clientWidth
  const context = target.getContext('2d')
  if (!size || !context) return
  const density = Math.min(window.devicePixelRatio || 1, 2)
  target.width = target.height = Math.round(size * density)
  context.scale(density, density)
  context.fillStyle = '#f7ffff'
  const center = size / 2
  const radius = size * 0.49
  for (const point of points) {
    const width = Math.max(1, size * (0.002 + point.depth * 0.00275))
    context.globalAlpha = 0.62 + point.depth * 0.35
    context.fillRect(center + point.x * radius, center - point.y * radius, width, width)
  }
}

let resize: ResizeObserver | undefined
onMounted(() => {
  if (!canvas.value) return
  resize = new ResizeObserver(draw)
  resize.observe(canvas.value)
  draw()
})
onBeforeUnmount(() => resize?.disconnect())
</script>

<style scoped>
.globe-figure { display: grid; align-content: center; justify-items: center; gap: 13px; min-width: 0; }
.globe-figure span { color: var(--muted); text-align: center; font-size: 11px; }
.globe-orbit {
  width: min(100%, 490px); aspect-ratio: 1; display: grid; place-items: center; border-radius: 50%;
  background: radial-gradient(circle at 50% 53%, #eef2f4 48%, #f5f7f8 72%);
}
.globe-sphere {
  width: 79%; aspect-ratio: 1; border-radius: 50%; overflow: hidden;
  background: radial-gradient(circle at 33% 22%, #b4f8ef 4%, #9be8e1 45%, #63bcc8 72%, #278aa4 100%);
  box-shadow: 11px 25px 44px -11px #7fbfc9b0, inset -15px -11px 30px #3f90af43, inset 8px 8px 22px #d0fff66e;
}
.globe-sphere canvas { display: block; width: 100%; height: 100%; }
</style>
